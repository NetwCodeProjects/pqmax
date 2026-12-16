//! The Max profile (SPEC §3, §5, §6; FORMAT.md §12–§16).
//!
//! Max = Standard's algorithms plus a second, third and fourth family in every
//! role. The extra algorithms claim no FIPS credit; the approved secret
//! (ML-KEM-1024) always comes first in a KDF input (SP 800-56C Rev. 2 §2).
//!
//! | Role | Construction |
//! |---|---|
//! | KEMs | ML-KEM-1024 + FrodoKEM-1344-SHAKE + Classic McEliece-8192128 + HQC-256 + ECDH P-521 |
//! | KDF | HKDF-SHA-512 XOR KMAC256 |
//! | Key wrap | AES-256-GCM inside XChaCha20-Poly1305 (separate keys) |
//! | Payload | XChaCha20 → Serpent-256-CTR → AES-256-GCM per chunk, Padmé padding |
//! | Integrity | HMAC-SHA-512 and KMAC256 header MACs; KMAC256 file tag (512 bits) |
//! | Signatures | ML-DSA-87 + SLH-DSA-SHAKE-256s + ECDSA P-521/SHA-512, all must verify |
//! | Passwords | Argon2id → PBKDF2-HMAC-SHA-512 → [key file] [YubiKey] → HKDF-SHA-512 XOR KMAC256 |
//! | Randomness | OS generator and AWS-LC generator mixed through SHA-512 |
//!
//! HQC: an extra key-exchange layer that claims no security credit, with
//! CVE-2025-52473 documented and no -O0 patch (owner decision, msg 274;
//! docs/HQC-CVE-REVIEW.md). The Max golden files are in tests/golden/max.

use std::fs::{self, File};
use std::io::{BufReader, Cursor, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use aws_lc_rs::encoding::AsBigEndian;
use aws_lc_rs::signature::KeyPair;
use aws_lc_rs::{aead, agreement, digest, hkdf, hmac, kem, pbkdf2, signature};
use chacha20::cipher::{KeyIvInit, StreamCipher};
use chacha20poly1305::aead::{Aead, KeyInit as AeadKeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ctr::cipher::InnerIvInit;
use subtle::ConstantTimeEq;
use tiny_keccak::{Hasher, Kmac};
use zeroize::Zeroizing;

use crate::format::{
    FLAG_SECRET_KEY, FLAG_SIGNED, FORMAT_VERSION, MAGIC, MAX_PASSWORD_STANZAS, MAX_STANZAS,
    MLKEM1024_CT_LEN, MLKEM1024_DK_LEN, MLKEM1024_EK_LEN, check_iterations,
};
use crate::keys::{MLDSA87_PK_LEN, MLDSA87_SEED_LEN, MLDSA87_SIG_LEN};
use crate::payload::{
    self, Decrypted, Destination, Metadata, SECRET_KEY_NAME, SafeOutput, chunk_nonce, validate_name,
};
use crate::pqc::{self, ExtraKem, SLH_PK_LEN, SLH_SIG_LEN, SLH_SK_LEN};
use crate::{CHUNK_CT_SIZE, CHUNK_SIZE, Error, Profile, Result, TAG_LEN};

// ---------------------------------------------------------------------------
// Sizes and labels (FORMAT.md §12–§16)

pub const P521_PUB_LEN: usize = 133;
pub const P521_SCALAR_LEN: usize = 66;
pub const ECDSA_P521_SIG_LEN: usize = 132;
pub const FILE_NONCE_LEN: usize = 16;
pub const XNONCE_LEN: usize = 24;
pub const FK_LEN: usize = 64;
/// FK under AES-256-GCM (64 + 16) under XChaCha20-Poly1305 (+ 16).
pub const MAX_WRAPPED_LEN: usize = FK_LEN + 16 + 16;
pub const HEADER_MACS_LEN: usize = 64 + 64;
pub const HEADER_HASH_LEN: usize = 128;
pub const FILE_TAG_LEN: usize = 64;

pub const STANZA_PUBKEY_MAX: u8 = 0x11;
pub const STANZA_PASSWORD_MAX: u8 = 0x12;
pub const PUBKEY_STANZA_LEN: usize = MLKEM1024_CT_LEN
    + pqc::FRODO_CT_LEN
    + pqc::MCE_CT_LEN
    + pqc::HQC_CT_LEN
    + P521_PUB_LEN
    + XNONCE_LEN
    + MAX_WRAPPED_LEN;
pub const PASSWORD_STANZA_LEN: usize = 32 + 4 + 4 + 4 + 4 + 1 + XNONCE_LEN + MAX_WRAPPED_LEN;
/// Bytes before the stanzas: prefix 12, two salts, file nonce, chunk size, count.
pub const HEADER_FIXED_LEN: usize = 12 + 32 + 32 + FILE_NONCE_LEN + 4 + 2;

pub const SIG_PLAIN_LEN: usize = 64 + MLDSA87_SIG_LEN + SLH_SIG_LEN + ECDSA_P521_SIG_LEN;
pub const SIG_BLOCK_LEN: usize = SIG_PLAIN_LEN + TAG_LEN;

/// Argon2id floors (SPEC §3) and ceilings (FORMAT.md §14.2, this 16 GB PC).
pub const ARGON2_MIN_M_KIB: u32 = 2 * 1024 * 1024;
pub const ARGON2_MAX_M_KIB: u32 = 4 * 1024 * 1024;
pub const ARGON2_MIN_T: u32 = 4;
pub const ARGON2_MAX_T: u32 = 16;
pub const ARGON2_LANES: u32 = 4;
pub const FACTOR_KEYFILE: u8 = 0x01;
pub const FACTOR_YUBIKEY: u8 = 0x02;
const KNOWN_FACTORS: u8 = FACTOR_KEYFILE | FACTOR_YUBIKEY;
/// Key files are read whole; anything larger is refused before reading.
pub const MAX_KEYFILE_LEN: u64 = 64 * 1024 * 1024;

pub const LABEL_MAX: &[u8] = b"pqmax v1 max";
pub const LABEL_PASSWORD: &[u8] = b"pqmax v1 max password";
pub const KMAC_S_KEK: &[u8] = b"pqmax v1 kek";
pub const KMAC_S_HEADER: &[u8] = b"pqmax v1 header";
pub const KMAC_S_FILE: &[u8] = b"pqmax v1 file";
pub const LABEL_HMAC: &[u8] = b"pqmax v1 max header-mac hmac-sha-512";
pub const LABEL_KMAC: &[u8] = b"pqmax v1 max header-mac kmac256";
pub const LABEL_AES: &[u8] = b"pqmax v1 max payload aes-256-gcm";
pub const LABEL_SERPENT: &[u8] = b"pqmax v1 max payload serpent-256";
pub const LABEL_XCHACHA: &[u8] = b"pqmax v1 max payload xchacha20";
pub const LABEL_FILE_TAG: &[u8] = b"pqmax v1 max file-tag kmac256";
pub const LABEL_SIG_BLOCK: &[u8] = b"pqmax v1 max signature-block";
const LABEL_RNG: &[u8] = b"pqmax v1 rng";

// ---------------------------------------------------------------------------
// Randomness: OS generator ‖ AWS-LC generator, mixed through SHA-512

/// One 64-byte output block from one block of each source (FORMAT.md §16.4).
pub fn mix_rng_block(counter: u32, aws_lc: &[u8; 64], os: &[u8; 64]) -> [u8; 64] {
    let mut ctx = digest::Context::new(&digest::SHA512);
    ctx.update(LABEL_RNG);
    ctx.update(&counter.to_be_bytes());
    ctx.update(aws_lc);
    ctx.update(os);
    let mut out = [0u8; 64];
    out.copy_from_slice(ctx.finish().as_ref());
    out
}

/// Fills `buf` with the mixed generator. Each block draws fresh bytes from both.
pub fn random_fill(buf: &mut [u8]) -> Result<()> {
    for (i, chunk) in buf.chunks_mut(64).enumerate() {
        let mut a = Zeroizing::new([0u8; 64]);
        let mut o = Zeroizing::new([0u8; 64]);
        crate::random_fill(&mut a[..])?;
        getrandom::fill(&mut o[..]).map_err(|_| Error::Crypto("OS random generator"))?;
        let block = Zeroizing::new(mix_rng_block(i as u32, &a, &o));
        chunk.copy_from_slice(&block[..chunk.len()]);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// KDF: HKDF-SHA-512 XOR KMAC256 (SPEC §6.2 step 4)

struct Len(usize);
impl hkdf::KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

pub fn hkdf_sha512(salt: &[u8], ikm: &[u8], info: &[u8], out: &mut [u8]) -> Result<()> {
    hkdf::Salt::new(hkdf::HKDF_SHA512, salt)
        .extract(ikm)
        .expand(&[info], Len(out.len()))
        .and_then(|okm| okm.fill(out))
        .map_err(|_| Error::Crypto("HKDF-SHA-512"))
}

/// KMAC256(K, X, L = 8·out.len(), S) (SP 800-185 §4.3).
pub fn kmac256(key: &[u8], parts: &[&[u8]], custom: &[u8], out: &mut [u8]) {
    let mut k = Kmac::v256(key, custom);
    for p in parts {
        k.update(p);
    }
    k.finalize(out);
}

/// 64 bytes = HKDF-SHA-512(salt, IKM, info) XOR KMAC256(IKM, salt ‖ info, 512, S).
pub fn hash_diverse_kdf(
    salt: &[u8],
    ikm: &[u8],
    info: &[u8],
    custom: &[u8],
) -> Result<Zeroizing<[u8; 64]>> {
    let mut a = Zeroizing::new([0u8; 64]);
    let mut b = Zeroizing::new([0u8; 64]);
    hkdf_sha512(salt, ikm, info, &mut a[..])?;
    kmac256(ikm, &[salt, info], custom, &mut b[..]);
    let mut out = Zeroizing::new([0u8; 64]);
    for i in 0..64 {
        out[i] = a[i] ^ b[i];
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Double wrap: AES-256-GCM(k_a) inside XChaCha20-Poly1305(k_b) (SPEC §6.2 step 5)

pub fn wrap_fk(kek: &[u8; 64], fk: &[u8; FK_LEN], xnonce: &[u8; XNONCE_LEN]) -> Result<Vec<u8>> {
    let inner_key = aead::LessSafeKey::new(
        aead::UnboundKey::new(&aead::AES_256_GCM, &kek[..32])
            .map_err(|_| Error::Crypto("wrap key"))?,
    );
    let mut inner = Zeroizing::new(fk.to_vec());
    inner_key
        .seal_in_place_append_tag(
            aead::Nonce::assume_unique_for_key([0u8; 12]),
            aead::Aad::empty(),
            &mut *inner,
        )
        .map_err(|_| Error::Crypto("AES-256-GCM wrap"))?;
    let outer = XChaCha20Poly1305::new_from_slice(&kek[32..])
        .map_err(|_| Error::Crypto("XChaCha20-Poly1305 key"))?;
    let nonce = XNonce::try_from(&xnonce[..]).map_err(|_| Error::Crypto("XChaCha nonce"))?;
    outer
        .encrypt(&nonce, &inner[..])
        .map_err(|_| Error::Crypto("XChaCha20-Poly1305 wrap"))
}

pub fn unwrap_fk(kek: &[u8; 64], xnonce: &[u8], wrapped: &[u8]) -> Option<Zeroizing<[u8; FK_LEN]>> {
    let outer = XChaCha20Poly1305::new_from_slice(&kek[32..]).ok()?;
    let nonce = XNonce::try_from(xnonce).ok()?;
    let mut inner = Zeroizing::new(outer.decrypt(&nonce, wrapped).ok()?);
    let inner_key =
        aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_256_GCM, &kek[..32]).ok()?);
    let pt = inner_key
        .open_in_place(
            aead::Nonce::assume_unique_for_key([0u8; 12]),
            aead::Aad::empty(),
            &mut inner,
        )
        .ok()?;
    if pt.len() != FK_LEN {
        return None;
    }
    let mut fk = Zeroizing::new([0u8; FK_LEN]);
    fk.copy_from_slice(pt);
    Some(fk)
}

// ---------------------------------------------------------------------------
// Keys (FORMAT.md §12)

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MaxSigningPublic {
    pub mldsa_pk: Vec<u8>,
    pub slh_pk: Vec<u8>,
    pub ecdsa_pub: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MaxPublic {
    pub mlkem_ek: Vec<u8>,
    pub frodo_pk: Vec<u8>,
    pub mce_pk: Vec<u8>,
    pub hqc_pk: Vec<u8>,
    pub ecdh_pub: Vec<u8>,
    pub signing: Option<MaxSigningPublic>,
}

pub const PUB_LEN_MAX: usize =
    12 + MLKEM1024_EK_LEN + pqc::FRODO_PK_LEN + pqc::MCE_PK_LEN + pqc::HQC_PK_LEN + P521_PUB_LEN;
pub const PUB_LEN_MAX_SIGNING: usize = PUB_LEN_MAX + MLDSA87_PK_LEN + SLH_PK_LEN + P521_PUB_LEN;

impl MaxPublic {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(PUB_LEN_MAX_SIGNING);
        out.extend(crate::keys::PUB_MAGIC);
        out.extend(crate::keys::BUNDLE_VERSION.to_be_bytes());
        out.push(Profile::Max.code());
        out.push(if self.signing.is_some() {
            crate::keys::BUNDLE_FLAG_SIGNING
        } else {
            0
        });
        for p in [
            &self.mlkem_ek,
            &self.frodo_pk,
            &self.mce_pk,
            &self.hqc_pk,
            &self.ecdh_pub,
        ] {
            out.extend(p);
        }
        if let Some(s) = &self.signing {
            out.extend(&s.mldsa_pk);
            out.extend(&s.slh_pk);
            out.extend(&s.ecdsa_pub);
        }
        out
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        if b.len() < 12 || b[..8] != crate::keys::PUB_MAGIC {
            return Err(Error::Malformed(
                "public key: magic (not a pqmax public key)".into(),
            ));
        }
        if u16::from_be_bytes([b[8], b[9]]) != crate::keys::BUNDLE_VERSION {
            return Err(Error::Unsupported("public key version".into()));
        }
        if b[10] != Profile::Max.code() {
            return Err(Error::Malformed("public key: not a Max key".into()));
        }
        let flags = b[11];
        if flags & !crate::keys::BUNDLE_FLAG_SIGNING != 0 {
            return Err(Error::Malformed(format!("public key flags {flags:#04x}")));
        }
        let signing = flags & crate::keys::BUNDLE_FLAG_SIGNING != 0;
        let want = if signing {
            PUB_LEN_MAX_SIGNING
        } else {
            PUB_LEN_MAX
        };
        if b.len() != want {
            return Err(Error::Malformed(format!(
                "public key length {} (expected {want})",
                b.len()
            )));
        }
        let mut at = 12;
        let mut take = |n: usize| {
            let s = b[at..at + n].to_vec();
            at += n;
            s
        };
        let p = MaxPublic {
            mlkem_ek: take(MLKEM1024_EK_LEN),
            frodo_pk: take(pqc::FRODO_PK_LEN),
            mce_pk: take(pqc::MCE_PK_LEN),
            hqc_pk: take(pqc::HQC_PK_LEN),
            ecdh_pub: take(P521_PUB_LEN),
            signing: None,
        };
        let signing = signing.then(|| MaxSigningPublic {
            mldsa_pk: take(MLDSA87_PK_LEN),
            slh_pk: take(SLH_PK_LEN),
            ecdsa_pub: take(P521_PUB_LEN),
        });
        let p = MaxPublic { signing, ..p };
        if p.ecdh_pub[0] != 0x04 || p.signing.as_ref().is_some_and(|s| s.ecdsa_pub[0] != 0x04) {
            return Err(Error::Malformed(
                "public key: EC point is not uncompressed".into(),
            ));
        }
        Ok(p)
    }

    /// SHA3-512 of the canonical bundle (SPEC §5).
    pub fn fingerprint(&self) -> [u8; 64] {
        let mut f = [0u8; 64];
        f.copy_from_slice(digest::digest(&digest::SHA3_512, &self.to_bytes()).as_ref());
        f
    }
}

pub struct MaxSigningSecret {
    pub mldsa_seed: Zeroizing<Vec<u8>>,
    pub slh_sk: Zeroizing<Vec<u8>>,
    pub ecdsa_d: Zeroizing<Vec<u8>>,
}

pub struct MaxSecret {
    pub public: MaxPublic,
    pub mlkem_dk: Zeroizing<Vec<u8>>,
    pub frodo_sk: Zeroizing<Vec<u8>>,
    pub mce_sk: Zeroizing<Vec<u8>>,
    pub hqc_sk: Zeroizing<Vec<u8>>,
    pub ecdh_d: Zeroizing<Vec<u8>>,
    pub signing: Option<MaxSigningSecret>,
}

impl MaxSecret {
    pub fn generate(signing: bool) -> Result<Self> {
        crate::require_fips()?;
        let dk = kem::DecapsulationKey::generate(&kem::ML_KEM_1024)
            .map_err(|_| Error::Crypto("ML-KEM-1024 keygen"))?;
        let mlkem_ek = dk
            .encapsulation_key()
            .and_then(|e| e.key_bytes())
            .map_err(|_| Error::Crypto("ML-KEM-1024 ek"))?
            .as_ref()
            .to_vec();
        let mlkem_dk = Zeroizing::new(
            dk.key_bytes()
                .map_err(|_| Error::Crypto("ML-KEM-1024 dk"))?
                .as_ref()
                .to_vec(),
        );
        let (frodo_pk, frodo_sk) = ExtraKem::FrodoKem1344Shake.keypair()?;
        let (mce_pk, mce_sk) = ExtraKem::ClassicMcEliece8192128.keypair()?;
        let (hqc_pk, hqc_sk) = ExtraKem::Hqc256.keypair()?;
        let ecdh = agreement::PrivateKey::generate(&agreement::ECDH_P521)
            .map_err(|_| Error::Crypto("ECDH P-521 keygen"))?;
        let ecdh_pub = ecdh
            .compute_public_key()
            .map_err(|_| Error::Crypto("ECDH public"))?
            .as_ref()
            .to_vec();
        let ecdh_d = Zeroizing::new(
            AsBigEndian::<aws_lc_rs::encoding::EcPrivateKeyBin>::as_be_bytes(&ecdh)
                .map_err(|_| Error::Crypto("ECDH export"))?
                .as_ref()
                .to_vec(),
        );
        let (sp, ss) = if signing {
            let mut seed = Zeroizing::new(vec![0u8; MLDSA87_SEED_LEN]);
            random_fill(&mut seed)?;
            let ml = signature::PqdsaKeyPair::from_seed(&signature::ML_DSA_87_SIGNING, &seed)
                .map_err(|_| Error::Crypto("ML-DSA-87 keygen"))?;
            let (slh_pk, slh_sk) = pqc::slh_keypair()?;
            let ec = signature::EcdsaKeyPair::generate(&signature::ECDSA_P521_SHA512_FIXED_SIGNING)
                .map_err(|_| Error::Crypto("ECDSA P-521 keygen"))?;
            let ecdsa_d = Zeroizing::new(
                ec.private_key()
                    .as_be_bytes()
                    .map_err(|_| Error::Crypto("ECDSA export"))?
                    .as_ref()
                    .to_vec(),
            );
            (
                Some(MaxSigningPublic {
                    mldsa_pk: ml.public_key().as_ref().to_vec(),
                    slh_pk,
                    ecdsa_pub: ec.public_key().as_ref().to_vec(),
                }),
                Some(MaxSigningSecret {
                    mldsa_seed: seed,
                    slh_sk,
                    ecdsa_d,
                }),
            )
        } else {
            (None, None)
        };
        Ok(MaxSecret {
            public: MaxPublic {
                mlkem_ek,
                frodo_pk,
                mce_pk,
                hqc_pk,
                ecdh_pub,
                signing: sp,
            },
            mlkem_dk,
            frodo_sk,
            mce_sk,
            hqc_sk,
            ecdh_d,
            signing: ss,
        })
    }

    /// "PQMAXSEC" ‖ version ‖ u32 public length ‖ public ‖ secrets in FORMAT.md §12.3 order.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let public = self.public.to_bytes();
        let mut out = Zeroizing::new(Vec::with_capacity(14 + public.len() + 70_000));
        out.extend(crate::keys::SEC_MAGIC);
        out.extend(crate::keys::BUNDLE_VERSION.to_be_bytes());
        out.extend((public.len() as u32).to_be_bytes());
        out.extend(&public);
        for s in [
            &self.mlkem_dk,
            &self.frodo_sk,
            &self.mce_sk,
            &self.hqc_sk,
            &self.ecdh_d,
        ] {
            out.extend(s.iter());
        }
        if let Some(s) = &self.signing {
            out.extend(s.mldsa_seed.iter());
            out.extend(s.slh_sk.iter());
            out.extend(s.ecdsa_d.iter());
        }
        out
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        let bad = |m: &str| Error::Malformed(format!("secret key: {m}"));
        if b.len() < 14 || b[..8] != crate::keys::SEC_MAGIC {
            return Err(bad("magic"));
        }
        if u16::from_be_bytes([b[8], b[9]]) != crate::keys::BUNDLE_VERSION {
            return Err(Error::Unsupported("secret key version".into()));
        }
        let plen = u32::from_be_bytes([b[10], b[11], b[12], b[13]]) as usize;
        if plen != PUB_LEN_MAX && plen != PUB_LEN_MAX_SIGNING {
            return Err(bad("public-bundle length"));
        }
        if b.len() < 14 + plen {
            return Err(bad("length"));
        }
        let public = MaxPublic::from_bytes(&b[14..14 + plen])?;
        let rest = &b[14 + plen..];
        let fixed = MLKEM1024_DK_LEN
            + pqc::FRODO_SK_LEN
            + pqc::MCE_SK_LEN
            + pqc::HQC_SK_LEN
            + P521_SCALAR_LEN;
        let want = fixed
            + if public.signing.is_some() {
                MLDSA87_SEED_LEN + SLH_SK_LEN + P521_SCALAR_LEN
            } else {
                0
            };
        if rest.len() != want {
            return Err(bad("length"));
        }
        let mut at = 0;
        let mut take = |n: usize| {
            let s = Zeroizing::new(rest[at..at + n].to_vec());
            at += n;
            s
        };
        let mlkem_dk = take(MLKEM1024_DK_LEN);
        let frodo_sk = take(pqc::FRODO_SK_LEN);
        let mce_sk = take(pqc::MCE_SK_LEN);
        let hqc_sk = take(pqc::HQC_SK_LEN);
        let ecdh_d = take(P521_SCALAR_LEN);
        let signing = public.signing.is_some().then(|| MaxSigningSecret {
            mldsa_seed: take(MLDSA87_SEED_LEN),
            slh_sk: take(SLH_SK_LEN),
            ecdsa_d: take(P521_SCALAR_LEN),
        });
        let s = MaxSecret {
            public,
            mlkem_dk,
            frodo_sk,
            mce_sk,
            hqc_sk,
            ecdh_d,
            signing,
        };
        s.check_consistency()?;
        Ok(s)
    }

    /// Every secret must match its public key. The three liboqs KEMs are
    /// checked by an encapsulate/decapsulate round trip.
    fn check_consistency(&self) -> Result<()> {
        let bad =
            |m: &str| Error::Malformed(format!("secret key does not match its public key: {m}"));
        if self.mlkem_dk[1536..1536 + MLKEM1024_EK_LEN] != self.public.mlkem_ek[..] {
            return Err(bad("ML-KEM-1024"));
        }
        for (k, pk, sk) in [
            (
                ExtraKem::FrodoKem1344Shake,
                &self.public.frodo_pk,
                &self.frodo_sk,
            ),
            (
                ExtraKem::ClassicMcEliece8192128,
                &self.public.mce_pk,
                &self.mce_sk,
            ),
            (ExtraKem::Hqc256, &self.public.hqc_pk, &self.hqc_sk),
        ] {
            let (ct, ss) = k.encapsulate(pk).map_err(|_| bad(k.name()))?;
            let ss2 = k.decapsulate(sk, &ct).map_err(|_| bad(k.name()))?;
            if !bool::from(ss.ct_eq(&ss2)) {
                return Err(bad(k.name()));
            }
        }
        let ecdh = agreement::PrivateKey::from_private_key(&agreement::ECDH_P521, &self.ecdh_d)
            .map_err(|_| bad("ECDH scalar"))?;
        if ecdh.compute_public_key().map_err(|_| bad("ECDH"))?.as_ref() != &self.public.ecdh_pub[..]
        {
            return Err(bad("ECDH P-521"));
        }
        if let (Some(s), Some(p)) = (&self.signing, &self.public.signing) {
            let ml =
                signature::PqdsaKeyPair::from_seed(&signature::ML_DSA_87_SIGNING, &s.mldsa_seed)
                    .map_err(|_| bad("ML-DSA-87"))?;
            if ml.public_key().as_ref() != &p.mldsa_pk[..] {
                return Err(bad("ML-DSA-87"));
            }
            if pqc::slh_public_from_secret(&s.slh_sk) != Some(&p.slh_pk[..]) {
                return Err(bad("SLH-DSA-SHAKE-256s"));
            }
            signature::EcdsaKeyPair::from_private_key_and_public_key(
                &signature::ECDSA_P521_SHA512_FIXED_SIGNING,
                &s.ecdsa_d,
                &p.ecdsa_pub,
            )
            .map_err(|_| bad("ECDSA P-521"))?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Password factors (SPEC §6.3; YubiKey behind a trait, test double only)

/// HMAC challenge-response as a YubiKey slot provides it. pqmax ships no
/// hardware backend: the only implementation is the test double. "Untested on hardware."
pub trait ChallengeResponse {
    fn respond(&self, challenge: &[u8]) -> Result<Zeroizing<Vec<u8>>>;
}

/// Test double: HMAC-SHA-1 with a fixed secret, 20-byte response like a
/// YubiKey HMAC-SHA1 slot. For tests only; untested on hardware.
pub struct YubiKeyTestDouble {
    pub secret: Vec<u8>,
}

impl ChallengeResponse for YubiKeyTestDouble {
    fn respond(&self, challenge: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let k = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &self.secret);
        Ok(Zeroizing::new(hmac::sign(&k, challenge).as_ref().to_vec()))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PasswordParams {
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
    pub pbkdf2_iterations: u32,
}

impl PasswordParams {
    /// SPEC §3 floors: 2 GiB, 4 passes, 4 lanes; PBKDF2 600,000.
    pub const FLOOR: PasswordParams = PasswordParams {
        m_kib: ARGON2_MIN_M_KIB,
        t: ARGON2_MIN_T,
        p: ARGON2_LANES,
        pbkdf2_iterations: crate::PBKDF2_MIN_ITERATIONS,
    };

    /// Checked by the parser before any allocation or derivation.
    pub fn check(&self) -> Result<()> {
        let f = |m: String| Err(Error::KdfParams(m));
        if self.m_kib < ARGON2_MIN_M_KIB {
            return f(format!(
                "Argon2id memory {} KiB below the floor {ARGON2_MIN_M_KIB}",
                self.m_kib
            ));
        }
        if self.m_kib > ARGON2_MAX_M_KIB {
            return f(format!(
                "Argon2id memory {} KiB above the ceiling {ARGON2_MAX_M_KIB}",
                self.m_kib
            ));
        }
        if self.t < ARGON2_MIN_T {
            return f(format!(
                "Argon2id passes {} below the floor {ARGON2_MIN_T}",
                self.t
            ));
        }
        if self.t > ARGON2_MAX_T {
            return f(format!(
                "Argon2id passes {} above the ceiling {ARGON2_MAX_T}",
                self.t
            ));
        }
        if self.p != ARGON2_LANES {
            return f(format!(
                "Argon2id lanes {} (must be {ARGON2_LANES})",
                self.p
            ));
        }
        check_iterations(self.pbkdf2_iterations).map_err(|e| match e {
            Error::KdfParams(m) => Error::KdfParams(format!("PBKDF2-HMAC-SHA-512 {m}")),
            other => other,
        })
    }
}

/// The secrets a password stanza can use. Values are never stored; the stanza
/// records only which factors were used.
pub struct PasswordFactors<'a> {
    pub passphrase: &'a [u8],
    pub keyfile: Option<&'a [u8]>,
    pub yubikey: Option<&'a dyn ChallengeResponse>,
}

impl PasswordFactors<'_> {
    fn bits(&self) -> u8 {
        (if self.keyfile.is_some() {
            FACTOR_KEYFILE
        } else {
            0
        }) | (if self.yubikey.is_some() {
            FACTOR_YUBIKEY
        } else {
            0
        })
    }
}

/// PK (64 bytes) for a password stanza (FORMAT.md §14.3).
pub fn password_key(
    f: &PasswordFactors<'_>,
    salt: &[u8; 32],
    params: &PasswordParams,
    factors: u8,
) -> Result<Zeroizing<[u8; 64]>> {
    params.check()?;
    if factors != f.bits() {
        return Err(Error::NoKey);
    }
    #[cfg(feature = "fuzzing")]
    crate::fuzz::note_password_kdf();
    let argon = argon2::Params::new(params.m_kib, params.t, params.p, Some(64))
        .map_err(|_| Error::KdfParams("Argon2id parameters".into()))?;
    let mut a = Zeroizing::new([0u8; 64]);
    argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, argon)
        .hash_password_into(f.passphrase, salt, &mut a[..])
        .map_err(|_| Error::Crypto("Argon2id"))?;
    let mut ikm = Zeroizing::new(vec![0u8; 64]);
    let n =
        std::num::NonZeroU32::new(params.pbkdf2_iterations).ok_or(Error::Crypto("iterations"))?;
    pbkdf2::derive(pbkdf2::PBKDF2_HMAC_SHA512, n, salt, &a[..], &mut ikm[..]);
    if let Some(kf) = f.keyfile {
        let k = hmac::Key::new(hmac::HMAC_SHA512, salt);
        ikm.extend_from_slice(hmac::sign(&k, kf).as_ref());
    }
    if let Some(y) = f.yubikey {
        ikm.extend_from_slice(&y.respond(salt)?);
    }
    let info = password_info(params, factors);
    hash_diverse_kdf(salt, &ikm, &info, KMAC_S_KEK)
}

fn password_info(params: &PasswordParams, factors: u8) -> Vec<u8> {
    let mut info = LABEL_PASSWORD.to_vec();
    info.push(factors);
    for v in [params.m_kib, params.t, params.p, params.pbkdf2_iterations] {
        info.extend(v.to_be_bytes());
    }
    info
}

// ---------------------------------------------------------------------------
// Header (FORMAT.md §13)

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MaxStanza {
    PublicKey {
        cts: [Vec<u8>; 4],
        eph_pub: Vec<u8>,
        xnonce: Vec<u8>,
        wrapped: Vec<u8>,
    },
    Password {
        salt: [u8; 32],
        params: PasswordParams,
        factors: u8,
        xnonce: Vec<u8>,
        wrapped: Vec<u8>,
    },
}

impl MaxStanza {
    pub fn type_name(&self) -> &'static str {
        match self {
            MaxStanza::PublicKey { .. } => {
                "public-key (ML-KEM-1024 + FrodoKEM-1344 + McEliece-8192128 + HQC-256 + ECDH P-521)"
            }
            MaxStanza::Password { .. } => "password (Argon2id → PBKDF2-HMAC-SHA-512)",
        }
    }
    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            MaxStanza::PublicKey {
                cts,
                eph_pub,
                xnonce,
                wrapped,
            } => {
                out.push(STANZA_PUBKEY_MAX);
                out.extend((PUBKEY_STANZA_LEN as u32).to_be_bytes());
                for c in cts {
                    out.extend(c);
                }
                out.extend(eph_pub);
                out.extend(xnonce);
                out.extend(wrapped);
            }
            MaxStanza::Password {
                salt,
                params,
                factors,
                xnonce,
                wrapped,
            } => {
                out.push(STANZA_PASSWORD_MAX);
                out.extend((PASSWORD_STANZA_LEN as u32).to_be_bytes());
                out.extend(salt);
                for v in [params.m_kib, params.t, params.p, params.pbkdf2_iterations] {
                    out.extend(v.to_be_bytes());
                }
                out.push(*factors);
                out.extend(xnonce);
                out.extend(wrapped);
            }
        }
    }
}

#[derive(Clone, Debug)]
pub struct MaxHeader {
    pub flags: u8,
    pub file_salt: [u8; 32],
    pub payload_salt: [u8; 32],
    pub file_nonce: [u8; FILE_NONCE_LEN],
    pub stanzas: Vec<MaxStanza>,
    pub raw: Vec<u8>,
}

impl MaxHeader {
    pub fn signed(&self) -> bool {
        self.flags & FLAG_SIGNED != 0
    }
    pub fn is_secret_key(&self) -> bool {
        self.flags & FLAG_SECRET_KEY != 0
    }
    pub fn mac_input(&self) -> &[u8] {
        &self.raw[..self.raw.len() - HEADER_MACS_LEN]
    }
    /// header_hash = SHA-512(raw) ‖ SHA3-512(raw) (SPEC §6.1).
    pub fn hash(&self) -> [u8; HEADER_HASH_LEN] {
        let mut h = [0u8; HEADER_HASH_LEN];
        h[..64].copy_from_slice(digest::digest(&digest::SHA512, &self.raw).as_ref());
        h[64..].copy_from_slice(digest::digest(&digest::SHA3_512, &self.raw).as_ref());
        h
    }
}

fn encode_header_body(
    flags: u8,
    file_salt: &[u8; 32],
    payload_salt: &[u8; 32],
    file_nonce: &[u8; 16],
    stanzas: &[MaxStanza],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        HEADER_FIXED_LEN + stanzas.len() * (5 + PUBKEY_STANZA_LEN) + HEADER_MACS_LEN,
    );
    out.extend(MAGIC);
    out.extend(FORMAT_VERSION.to_be_bytes());
    out.push(Profile::Max.code());
    out.push(flags);
    out.extend(file_salt);
    out.extend(payload_salt);
    out.extend(file_nonce);
    out.extend((CHUNK_SIZE as u32).to_be_bytes());
    out.extend((stanzas.len() as u16).to_be_bytes());
    for s in stanzas {
        s.encode(&mut out);
    }
    out
}

struct Taker<'a, R: Read> {
    inner: &'a mut R,
    raw: Vec<u8>,
}

impl<R: Read> Taker<'_, R> {
    fn take(&mut self, n: usize) -> Result<&[u8]> {
        let start = self.raw.len();
        self.raw.resize(start + n, 0);
        self.inner.read_exact(&mut self.raw[start..]).map_err(|e| {
            if e.kind() == std::io::ErrorKind::UnexpectedEof {
                Error::Truncated
            } else {
                Error::Io("reading header".into(), e)
            }
        })?;
        Ok(&self.raw[start..])
    }
    fn u32(&mut self) -> Result<u32> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
}

/// Parses a Max header. Every length is fixed; the password parameters are
/// checked against their floors and ceilings before anything is derived or
/// allocated beyond the stanza itself.
pub fn parse_header<R: Read>(input: &mut R) -> Result<MaxHeader> {
    let mut t = Taker {
        inner: input,
        raw: Vec::with_capacity(64 * 1024),
    };
    if t.take(8)? != MAGIC {
        return Err(Error::Malformed("magic: not a pqmax file".into()));
    }
    let v = t.take(2)?;
    let version = u16::from_be_bytes([v[0], v[1]]);
    if version != FORMAT_VERSION {
        return Err(Error::Unsupported(format!(
            "format version {version}; this build reads version {FORMAT_VERSION}"
        )));
    }
    let profile = t.take(1)?[0];
    if profile != Profile::Max.code() {
        return Err(Error::Malformed(format!(
            "profile byte {profile:#04x}; expected Max"
        )));
    }
    let flags = t.take(1)?[0];
    if flags & !(FLAG_SIGNED | FLAG_SECRET_KEY) != 0 {
        return Err(Error::Malformed(format!(
            "flags: undefined bits set ({flags:#04x})"
        )));
    }
    let mut file_salt = [0u8; 32];
    file_salt.copy_from_slice(t.take(32)?);
    let mut payload_salt = [0u8; 32];
    payload_salt.copy_from_slice(t.take(32)?);
    let mut file_nonce = [0u8; 16];
    file_nonce.copy_from_slice(t.take(16)?);
    let chunk = t.u32()?;
    if chunk as usize != CHUNK_SIZE {
        return Err(Error::Malformed(format!(
            "chunk size {chunk}; version 1 requires {CHUNK_SIZE}"
        )));
    }
    let c = t.take(2)?;
    let count = u16::from_be_bytes([c[0], c[1]]);
    if count == 0 || count > MAX_STANZAS {
        return Err(Error::Malformed(format!(
            "stanza count {count}; allowed 1..={MAX_STANZAS}"
        )));
    }
    let mut stanzas = Vec::with_capacity(count as usize);
    let mut passwords = 0usize;
    for i in 0..count {
        let ty = t.take(1)?[0];
        let len = t.u32()? as usize;
        let expect = match ty {
            STANZA_PUBKEY_MAX => PUBKEY_STANZA_LEN,
            STANZA_PASSWORD_MAX => {
                passwords += 1;
                if passwords > MAX_PASSWORD_STANZAS {
                    return Err(Error::KdfParams(format!(
                        "header: {passwords} password stanzas (max {MAX_PASSWORD_STANZAS})"
                    )));
                }
                PASSWORD_STANZA_LEN
            }
            0x01 | 0x02 => {
                return Err(Error::Malformed(format!(
                    "stanza {i}: Standard stanza type {ty:#04x} in a Max file (profiles cannot be mixed)"
                )));
            }
            _ => {
                return Err(Error::Malformed(format!(
                    "stanza {i}: unknown type {ty:#04x}"
                )));
            }
        };
        if len != expect {
            return Err(Error::Malformed(format!(
                "stanza {i}: length {len}, type {ty:#04x} requires {expect}"
            )));
        }
        let body = t.take(len)?.to_vec();
        stanzas.push(if ty == STANZA_PUBKEY_MAX {
            let mut at = 0;
            let mut take = |n: usize| {
                let s = body[at..at + n].to_vec();
                at += n;
                s
            };
            MaxStanza::PublicKey {
                cts: [
                    take(MLKEM1024_CT_LEN),
                    take(pqc::FRODO_CT_LEN),
                    take(pqc::MCE_CT_LEN),
                    take(pqc::HQC_CT_LEN),
                ],
                eph_pub: take(P521_PUB_LEN),
                xnonce: take(XNONCE_LEN),
                wrapped: take(MAX_WRAPPED_LEN),
            }
        } else {
            let mut salt = [0u8; 32];
            salt.copy_from_slice(&body[..32]);
            let u = |o: usize| u32::from_be_bytes([body[o], body[o + 1], body[o + 2], body[o + 3]]);
            let params = PasswordParams {
                m_kib: u(32),
                t: u(36),
                p: u(40),
                pbkdf2_iterations: u(44),
            };
            params.check().map_err(|e| match e {
                Error::KdfParams(m) => Error::KdfParams(format!("stanza {i}: {m}")),
                other => other,
            })?;
            let factors = body[48];
            if factors & !KNOWN_FACTORS != 0 {
                return Err(Error::Malformed(format!(
                    "stanza {i}: undefined factor bits {factors:#04x}"
                )));
            }
            MaxStanza::Password {
                salt,
                params,
                factors,
                xnonce: body[49..49 + XNONCE_LEN].to_vec(),
                wrapped: body[49 + XNONCE_LEN..].to_vec(),
            }
        });
    }
    if flags & FLAG_SECRET_KEY != 0
        && stanzas
            .iter()
            .any(|s| !matches!(s, MaxStanza::Password { .. }))
    {
        return Err(Error::Malformed(
            "secret-key file: only password stanzas are allowed".into(),
        ));
    }
    t.take(HEADER_MACS_LEN)?;
    Ok(MaxHeader {
        flags,
        file_salt,
        payload_salt,
        file_nonce,
        stanzas,
        raw: t.raw,
    })
}

// ---------------------------------------------------------------------------
// Stanzas (FORMAT.md §14)

/// IKM = ss_mlkem ‖ ss_frodo ‖ ss_mceliece ‖ ss_hqc ‖ ss_ecdh: approved secret first.
pub fn kem_ikm(ss: &[&[u8]; 5]) -> Zeroizing<Vec<u8>> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(4 * 32 + P521_SCALAR_LEN));
    for s in ss {
        ikm.extend_from_slice(s);
    }
    ikm
}

/// info = "pqmax v1 max" ‖ SHA-512(ct_mlkem ‖ ct_frodo ‖ ct_mce ‖ ct_hqc ‖ eph) ‖ fingerprint.
pub fn kem_info(cts: &[Vec<u8>; 4], eph_pub: &[u8], fp: &[u8; 64]) -> Vec<u8> {
    let mut ctx = digest::Context::new(&digest::SHA512);
    for c in cts {
        ctx.update(c);
    }
    ctx.update(eph_pub);
    let mut info = LABEL_MAX.to_vec();
    info.extend_from_slice(ctx.finish().as_ref());
    info.extend_from_slice(fp);
    info
}

fn seal_pubkey_stanza(
    fk: &[u8; FK_LEN],
    file_salt: &[u8; 32],
    to: &MaxPublic,
) -> Result<MaxStanza> {
    let ek = kem::EncapsulationKey::new(&kem::ML_KEM_1024, &to.mlkem_ek)
        .map_err(|_| Error::BadKey("ML-KEM-1024 encapsulation key length".into()))?;
    let (ct0, ss0) = ek
        .encapsulate()
        .map_err(|_| Error::BadKey("ML-KEM-1024 encapsulation key failed validation".into()))?;
    let (ct1, ss1) = ExtraKem::FrodoKem1344Shake.encapsulate(&to.frodo_pk)?;
    let (ct2, ss2) = ExtraKem::ClassicMcEliece8192128.encapsulate(&to.mce_pk)?;
    let (ct3, ss3) = ExtraKem::Hqc256.encapsulate(&to.hqc_pk)?;
    let eph = agreement::PrivateKey::generate(&agreement::ECDH_P521)
        .map_err(|_| Error::Crypto("ECDH key generation"))?;
    let eph_pub = eph
        .compute_public_key()
        .map_err(|_| Error::Crypto("ECDH public key"))?
        .as_ref()
        .to_vec();
    let ss4 = agreement::agree(
        &eph,
        agreement::UnparsedPublicKey::new(&agreement::ECDH_P521, &to.ecdh_pub),
        Error::BadKey("ECDH P-521 public key failed validation".into()),
        |z| Ok(Zeroizing::new(z.to_vec())),
    )?;
    let ikm = kem_ikm(&[ss0.as_ref(), &ss1, &ss2, &ss3, &ss4]);
    let cts = [ct0.as_ref().to_vec(), ct1, ct2, ct3];
    let info = kem_info(&cts, &eph_pub, &to.fingerprint());
    let kek = hash_diverse_kdf(file_salt, &ikm, &info, KMAC_S_KEK)?;
    let mut xnonce = [0u8; XNONCE_LEN];
    random_fill(&mut xnonce)?;
    Ok(MaxStanza::PublicKey {
        cts,
        eph_pub,
        xnonce: xnonce.to_vec(),
        wrapped: wrap_fk(&kek, fk, &xnonce)?,
    })
}

fn open_pubkey_stanza(
    stanza: &MaxStanza,
    file_salt: &[u8; 32],
    me: &MaxSecret,
) -> Option<Zeroizing<[u8; FK_LEN]>> {
    let MaxStanza::PublicKey {
        cts,
        eph_pub,
        xnonce,
        wrapped,
    } = stanza
    else {
        return None;
    };
    let dk = kem::DecapsulationKey::new(&kem::ML_KEM_1024, &me.mlkem_dk).ok()?;
    let ss0 = dk.decapsulate(kem::Ciphertext::from(&cts[0][..])).ok()?;
    let ss1 = ExtraKem::FrodoKem1344Shake
        .decapsulate(&me.frodo_sk, &cts[1])
        .ok()?;
    let ss2 = ExtraKem::ClassicMcEliece8192128
        .decapsulate(&me.mce_sk, &cts[2])
        .ok()?;
    let ss3 = ExtraKem::Hqc256.decapsulate(&me.hqc_sk, &cts[3]).ok()?;
    let d = agreement::PrivateKey::from_private_key(&agreement::ECDH_P521, &me.ecdh_d).ok()?;
    let ss4 = agreement::agree(
        &d,
        agreement::UnparsedPublicKey::new(&agreement::ECDH_P521, eph_pub),
        (),
        |z| Ok(Zeroizing::new(z.to_vec())),
    )
    .ok()?;
    let ikm = kem_ikm(&[ss0.as_ref(), &ss1, &ss2, &ss3, &ss4]);
    let info = kem_info(cts, eph_pub, &me.public.fingerprint());
    let kek = hash_diverse_kdf(file_salt, &ikm, &info, KMAC_S_KEK).ok()?;
    unwrap_fk(&kek, xnonce, wrapped)
}

fn seal_password_stanza(
    fk: &[u8; FK_LEN],
    f: &PasswordFactors<'_>,
    params: &PasswordParams,
) -> Result<MaxStanza> {
    params.check()?;
    let mut salt = [0u8; 32];
    random_fill(&mut salt)?;
    let factors = f.bits();
    let pk = password_key(f, &salt, params, factors)?;
    let mut xnonce = [0u8; XNONCE_LEN];
    random_fill(&mut xnonce)?;
    Ok(MaxStanza::Password {
        salt,
        params: *params,
        factors,
        xnonce: xnonce.to_vec(),
        wrapped: wrap_fk(&pk, fk, &xnonce)?,
    })
}

// ---------------------------------------------------------------------------
// File keys (SPEC §6.4, HKDF-SHA-512, salt = payload salt)

pub struct MaxFileKeys {
    pub header_hmac: Zeroizing<[u8; 64]>,
    pub header_kmac: Zeroizing<[u8; 64]>,
    pub aes: Zeroizing<[u8; 32]>,
    pub serpent: Zeroizing<[u8; 32]>,
    pub xchacha: Zeroizing<[u8; 32]>,
    pub file_tag: Zeroizing<[u8; 64]>,
    pub sig_block: Zeroizing<[u8; 32]>,
}

impl MaxFileKeys {
    pub fn derive(fk: &[u8; FK_LEN], payload_salt: &[u8; 32]) -> Result<Self> {
        let mut k = MaxFileKeys {
            header_hmac: Zeroizing::new([0u8; 64]),
            header_kmac: Zeroizing::new([0u8; 64]),
            aes: Zeroizing::new([0u8; 32]),
            serpent: Zeroizing::new([0u8; 32]),
            xchacha: Zeroizing::new([0u8; 32]),
            file_tag: Zeroizing::new([0u8; 64]),
            sig_block: Zeroizing::new([0u8; 32]),
        };
        hkdf_sha512(payload_salt, fk, LABEL_HMAC, &mut k.header_hmac[..])?;
        hkdf_sha512(payload_salt, fk, LABEL_KMAC, &mut k.header_kmac[..])?;
        hkdf_sha512(payload_salt, fk, LABEL_AES, &mut k.aes[..])?;
        hkdf_sha512(payload_salt, fk, LABEL_SERPENT, &mut k.serpent[..])?;
        hkdf_sha512(payload_salt, fk, LABEL_XCHACHA, &mut k.xchacha[..])?;
        hkdf_sha512(payload_salt, fk, LABEL_FILE_TAG, &mut k.file_tag[..])?;
        hkdf_sha512(payload_salt, fk, LABEL_SIG_BLOCK, &mut k.sig_block[..])?;
        Ok(k)
    }

    /// HMAC-SHA-512 ‖ KMAC256(L = 512, S = "pqmax v1 header") over the header body.
    fn header_macs(&self, body: &[u8]) -> [u8; HEADER_MACS_LEN] {
        let mut out = [0u8; HEADER_MACS_LEN];
        out[..64].copy_from_slice(
            hmac::sign(
                &hmac::Key::new(hmac::HMAC_SHA512, &self.header_hmac[..]),
                body,
            )
            .as_ref(),
        );
        kmac256(
            &self.header_kmac[..],
            &[body],
            KMAC_S_HEADER,
            &mut out[64..],
        );
        out
    }
}

/// Tries every stanza, then verifies both header MACs in constant time.
pub fn recover_file_key(
    header: &MaxHeader,
    identity: &MaxIdentity<'_>,
) -> Result<(Zeroizing<[u8; FK_LEN]>, MaxFileKeys)> {
    for s in &header.stanzas {
        let fk = match (identity, s) {
            (MaxIdentity::Secret(me), MaxStanza::PublicKey { .. }) => {
                open_pubkey_stanza(s, &header.file_salt, me)
            }
            (
                MaxIdentity::Password(f),
                MaxStanza::Password {
                    salt,
                    params,
                    factors,
                    xnonce,
                    wrapped,
                },
            ) => {
                if *factors != f.bits() {
                    None
                } else {
                    let pk = password_key(f, salt, params, *factors)?;
                    unwrap_fk(&pk, xnonce, wrapped)
                }
            }
            _ => None,
        };
        if let Some(fk) = fk {
            let keys = MaxFileKeys::derive(&fk, &header.payload_salt)?;
            let want = keys.header_macs(header.mac_input());
            let got = &header.raw[header.raw.len() - HEADER_MACS_LEN..];
            if !bool::from(want[..].ct_eq(got)) {
                return Err(Error::HeaderAuth);
            }
            return Ok((fk, keys));
        }
    }
    Err(Error::NoKey)
}

// ---------------------------------------------------------------------------
// Payload (FORMAT.md §15)

/// Padmé (Nikitin et al., PURBs, §4): pads L so that at most O(log log L) bits leak.
pub fn padme(l: u64) -> u64 {
    if l < 2 {
        return l;
    }
    let e = 63 - l.leading_zeros() as u64; // floor(log2 L)
    let s = 64 - e.leading_zeros() as u64; // floor(log2 E) + 1
    let last_bits = e - s;
    let mask = (1u64 << last_bits) - 1;
    (l + mask) & !mask
}

/// XChaCha20 then Serpent-256-CTR over one chunk (encrypt direction; both are
/// stream ciphers, so applying them again in reverse order decrypts).
fn inner_layers(
    keys: &MaxFileKeys,
    file_nonce: &[u8; 16],
    index: u64,
    buf: &mut [u8],
    decrypt: bool,
) -> Result<()> {
    let mut xn = [0u8; XNONCE_LEN];
    xn[..16].copy_from_slice(file_nonce);
    xn[16..].copy_from_slice(&index.to_be_bytes());
    let mut x = chacha20::XChaCha20::new_from_slices(&keys.xchacha[..], &xn)
        .map_err(|_| Error::Crypto("XChaCha20 key"))?;
    // Serpent-256 is built with new_from_slice (the KeyIvInit path would be
    // Serpent-128; DECISIONS.md M3 rule) and wrapped in CTR via InnerIvInit.
    let cipher = serpent::Serpent::new_from_slice(&keys.serpent[..])
        .map_err(|_| Error::Crypto("Serpent-256 key"))?;
    let mut iv = [0u8; 16];
    iv[..8].copy_from_slice(&index.to_be_bytes());
    let core =
        ctr::CtrCore::<serpent::Serpent, ctr::flavors::Ctr128BE>::inner_iv_slice_init(cipher, &iv)
            .map_err(|_| Error::Crypto("Serpent CTR"))?;
    let mut s = ctr::Ctr128BE::<serpent::Serpent>::from_core(core);
    if decrypt {
        s.apply_keystream(buf);
        x.apply_keystream(buf);
    } else {
        x.apply_keystream(buf);
        s.apply_keystream(buf);
    }
    Ok(())
}

/// Serpent key-size guard on the shipped path: the CTR wrapper must refuse a
/// 32-byte key through KeyIvInit (that path would silently be Serpent-128).
pub fn serpent_keyiv_path_refuses_32_byte_key() -> bool {
    ctr::Ctr128BE::<serpent::Serpent>::new_from_slices(&[0u8; 32], &[0u8; 16]).is_err()
}

pub fn layout(header_len: u64, total_len: u64, signed: bool) -> Result<(u64, usize)> {
    let tail = FILE_TAG_LEN as u64 + if signed { SIG_BLOCK_LEN as u64 } else { 0 };
    let payload = total_len
        .checked_sub(header_len + tail)
        .ok_or(Error::Truncated)?;
    if payload < (TAG_LEN + 1) as u64 {
        return Err(Error::Truncated);
    }
    let full = CHUNK_CT_SIZE as u64;
    let n = payload.div_ceil(full);
    let last = payload - (n - 1) * full;
    if last < (TAG_LEN + 1) as u64 {
        return Err(Error::Chunk(n - 1));
    }
    Ok((n, last as usize))
}

pub enum MaxRecipient<'a> {
    Public(&'a MaxPublic),
    Password {
        factors: PasswordFactors<'a>,
        params: PasswordParams,
    },
}

pub enum MaxIdentity<'a> {
    Secret(&'a MaxSecret),
    Password(PasswordFactors<'a>),
}

pub struct MaxEncryptRequest<'a> {
    pub recipients: Vec<MaxRecipient<'a>>,
    pub signer: Option<&'a MaxSecret>,
    pub secret_key_file: bool,
}

pub fn sig_message(hh: &[u8; HEADER_HASH_LEN], file_tag: &[u8]) -> Vec<u8> {
    let mut m = payload::SIG_MESSAGE_LABEL.to_vec();
    m.extend_from_slice(hh);
    m.extend_from_slice(file_tag);
    m
}

/// (ML-DSA-87, SLH-DSA-SHAKE-256s, ECDSA P-521 fixed) over `msg`.
pub fn sign_message(signer: &MaxSecret, msg: &[u8]) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    let (s, p) = match (&signer.signing, &signer.public.signing) {
        (Some(s), Some(p)) => (s, p),
        _ => {
            return Err(Error::Signature(
                "this key pair cannot sign (generate it with --sign)".into(),
            ));
        }
    };
    let ml = signature::PqdsaKeyPair::from_seed(&signature::ML_DSA_87_SIGNING, &s.mldsa_seed)
        .map_err(|_| Error::Crypto("ML-DSA-87 key"))?;
    let mut mls = vec![0u8; MLDSA87_SIG_LEN];
    if ml
        .sign(msg, &mut mls)
        .map_err(|_| Error::Crypto("ML-DSA-87 sign"))?
        != MLDSA87_SIG_LEN
    {
        return Err(Error::Crypto("ML-DSA-87 signature length"));
    }
    let slh = pqc::slh_sign(&s.slh_sk, msg)?;
    let ec = signature::EcdsaKeyPair::from_private_key_and_public_key(
        &signature::ECDSA_P521_SHA512_FIXED_SIGNING,
        &s.ecdsa_d,
        &p.ecdsa_pub,
    )
    .map_err(|_| Error::Crypto("ECDSA key"))?;
    let ecs = ec
        .sign(&aws_lc_rs::rand::SystemRandom::new(), msg)
        .map_err(|_| Error::Crypto("ECDSA sign"))?
        .as_ref()
        .to_vec();
    if ecs.len() != ECDSA_P521_SIG_LEN {
        return Err(Error::Crypto("ECDSA signature length"));
    }
    Ok((mls, slh, ecs))
}

/// Verdicts of the three signatures; the block passes only if all three are true.
pub fn verify_three(
    p: &MaxSigningPublic,
    msg: &[u8],
    ml: &[u8],
    slh: &[u8],
    ec: &[u8],
) -> [bool; 3] {
    [
        signature::UnparsedPublicKey::new(&signature::ML_DSA_87, &p.mldsa_pk)
            .verify(msg, ml)
            .is_ok(),
        pqc::slh_verify(&p.slh_pk, msg, slh),
        signature::UnparsedPublicKey::new(&signature::ECDSA_P521_SHA512_FIXED, &p.ecdsa_pub)
            .verify(msg, ec)
            .is_ok(),
    ]
}

pub fn encrypt_stream<R: Read, W: Write>(
    req: &MaxEncryptRequest<'_>,
    meta: &Metadata,
    src: &mut R,
    out: &mut W,
) -> Result<MaxHeader> {
    encrypt_stream_inner(req, meta, src, out, 0, None)
}

/// Tamper-suite hook (tests only): writes a fully authenticated file whose
/// Padmé padding is `pad_byte` instead of zero, and/or whose padded length is
/// `total` instead of Padmé's. The decryptor must refuse both.
#[doc(hidden)]
pub fn encrypt_stream_bad_padding<R: Read, W: Write>(
    req: &MaxEncryptRequest<'_>,
    meta: &Metadata,
    src: &mut R,
    out: &mut W,
    pad_byte: u8,
    total: Option<u64>,
) -> Result<MaxHeader> {
    encrypt_stream_inner(req, meta, src, out, pad_byte, total)
}

fn encrypt_stream_inner<R: Read, W: Write>(
    req: &MaxEncryptRequest<'_>,
    meta: &Metadata,
    src: &mut R,
    out: &mut W,
    pad_byte: u8,
    total_override: Option<u64>,
) -> Result<MaxHeader> {
    crate::require_fips()?;
    if req.recipients.is_empty() {
        return Err(Error::Malformed("no recipients".into()));
    }
    if req.recipients.len() > MAX_STANZAS as usize {
        return Err(Error::Malformed(format!(
            "at most {MAX_STANZAS} recipients"
        )));
    }
    let pw = req
        .recipients
        .iter()
        .filter(|r| matches!(r, MaxRecipient::Password { .. }))
        .count();
    if pw > MAX_PASSWORD_STANZAS {
        return Err(Error::KdfParams(format!(
            "{pw} passphrase recipients; a file holds at most {MAX_PASSWORD_STANZAS} password stanzas"
        )));
    }
    validate_name(&meta.name)?;
    let mut fk = Zeroizing::new([0u8; FK_LEN]);
    random_fill(&mut fk[..])?;
    let mut file_salt = [0u8; 32];
    let mut payload_salt = [0u8; 32];
    let mut file_nonce = [0u8; 16];
    random_fill(&mut file_salt)?;
    random_fill(&mut payload_salt)?;
    random_fill(&mut file_nonce)?;
    let mut stanzas = Vec::with_capacity(req.recipients.len());
    for r in &req.recipients {
        stanzas.push(match r {
            MaxRecipient::Public(p) => seal_pubkey_stanza(&fk, &file_salt, p)?,
            MaxRecipient::Password { factors, params } => {
                seal_password_stanza(&fk, factors, params)?
            }
        });
    }
    let mut flags = 0u8;
    if let Some(s) = req.signer {
        if s.signing.is_none() {
            return Err(Error::Signature(
                "the signing key pair has no signature keys (generate it with --sign)".into(),
            ));
        }
        flags |= FLAG_SIGNED;
    }
    if req.secret_key_file {
        flags |= FLAG_SECRET_KEY;
    }
    let keys = MaxFileKeys::derive(&fk, &payload_salt)?;
    let mut raw = encode_header_body(flags, &file_salt, &payload_salt, &file_nonce, &stanzas);
    let macs = keys.header_macs(&raw);
    raw.extend_from_slice(&macs);
    let header = parse_header(&mut Cursor::new(&raw))?;
    let hh = header.hash();
    out.write_all(&raw)
        .map_err(|e| Error::Io("writing header".into(), e))?;

    let meta_bytes = meta.encode();
    let unpadded = meta_bytes.len() as u64 + meta.size;
    let total = total_override
        .unwrap_or_else(|| padme(unpadded))
        .max(unpadded);
    let n = total.div_ceil(CHUNK_SIZE as u64);
    let aes = aead::LessSafeKey::new(
        aead::UnboundKey::new(&aead::AES_256_GCM, &keys.aes[..])
            .map_err(|_| Error::Crypto("payload key"))?,
    );
    let mut tag = Kmac::v256(&keys.file_tag[..], KMAC_S_FILE);
    tag.update(&hh);
    let padding = std::io::repeat(pad_byte).take(total - unpadded);
    let mut stream = Cursor::new(meta_bytes)
        .chain(src.by_ref().take(meta.size))
        .chain(padding);
    let mut buf = Zeroizing::new(vec![0u8; CHUNK_SIZE]);
    for i in 0..n {
        let len = (total - i * CHUNK_SIZE as u64).min(CHUNK_SIZE as u64) as usize;
        stream
            .read_exact(&mut buf[..len])
            .map_err(|e| match e.kind() {
                std::io::ErrorKind::UnexpectedEof => Error::Metadata(
                    "input ended before its recorded size (file changed while reading?)".into(),
                ),
                _ => Error::Io("reading input".into(), e),
            })?;
        inner_layers(&keys, &file_nonce, i, &mut buf[..len], false)?;
        let t = aes
            .seal_in_place_separate_tag(
                aead::Nonce::assume_unique_for_key(chunk_nonce(i, i == n - 1)),
                aead::Aad::from(&hh[..]),
                &mut buf[..len],
            )
            .map_err(|_| Error::Crypto("AES-256-GCM seal"))?;
        out.write_all(&buf[..len])
            .map_err(|e| Error::Io("writing chunk".into(), e))?;
        out.write_all(t.as_ref())
            .map_err(|e| Error::Io("writing chunk".into(), e))?;
        tag.update(&buf[..len]);
        tag.update(t.as_ref());
    }
    let mut probe = [0u8; 1];
    if src
        .read(&mut probe)
        .map_err(|e| Error::Io("reading input".into(), e))?
        != 0
    {
        return Err(Error::Metadata(
            "input is longer than its recorded size (file changed while reading?)".into(),
        ));
    }
    let mut file_tag = [0u8; FILE_TAG_LEN];
    tag.finalize(&mut file_tag);
    out.write_all(&file_tag)
        .map_err(|e| Error::Io("writing file tag".into(), e))?;
    if let Some(signer) = req.signer {
        let msg = sig_message(&hh, &file_tag);
        let (ml, slh, ec) = sign_message(signer, &msg)?;
        let mut block = Zeroizing::new(Vec::with_capacity(SIG_BLOCK_LEN));
        block.extend_from_slice(&signer.public.fingerprint());
        block.extend_from_slice(&ml);
        block.extend_from_slice(&slh);
        block.extend_from_slice(&ec);
        aead::LessSafeKey::new(
            aead::UnboundKey::new(&aead::AES_256_GCM, &keys.sig_block[..])
                .map_err(|_| Error::Crypto("signature-block key"))?,
        )
        .seal_in_place_append_tag(
            aead::Nonce::assume_unique_for_key([0u8; 12]),
            aead::Aad::from(&hh[..]),
            &mut *block,
        )
        .map_err(|_| Error::Crypto("signature-block seal"))?;
        out.write_all(&block)
            .map_err(|e| Error::Io("writing signature block".into(), e))?;
    }
    out.flush()
        .map_err(|e| Error::Io("writing output".into(), e))?;
    Ok(header)
}

/// Decrypts a whole Max file into `out`; `out` may be used only if this returns Ok.
pub fn decrypt_stream<R: Read, W: Write>(
    src: &mut R,
    total_len: u64,
    identity: &MaxIdentity<'_>,
    signer: Option<&MaxPublic>,
    secret_key_file: bool,
    out: &mut W,
) -> Result<Decrypted> {
    decrypt_stream_signers(
        src,
        total_len,
        identity,
        signer.as_slice(),
        secret_key_file,
        out,
    )
}

/// [`decrypt_stream`] with any number of candidate signer keys: a signed file is
/// verified with the candidate whose fingerprint the signature block names, and
/// refused when none matches. An unsigned file must get no candidates.
pub fn decrypt_stream_signers<R: Read, W: Write>(
    src: &mut R,
    total_len: u64,
    identity: &MaxIdentity<'_>,
    signers: &[&MaxPublic],
    secret_key_file: bool,
    out: &mut W,
) -> Result<Decrypted> {
    crate::require_fips()?;
    let header = parse_header(src)?;
    if header.is_secret_key() && !secret_key_file {
        return Err(Error::Malformed(
            "this is a pqmax secret-key file; it is never decrypted to disk".into(),
        ));
    }
    if !header.is_secret_key() && secret_key_file {
        return Err(Error::Malformed("not a pqmax secret-key file".into()));
    }
    match (header.signed(), signers.is_empty()) {
        (true, true) => {
            return Err(Error::Signature(
                "the file is signed: pass the signer's public key (--signer <pub>) to verify it"
                    .into(),
            ));
        }
        (false, false) => {
            return Err(Error::Signature(
                "--signer was given but the file is not signed".into(),
            ));
        }
        (true, false) if signers.iter().any(|p| p.signing.is_none()) => {
            return Err(Error::Signature(
                "the --signer public key has no signature keys".into(),
            ));
        }
        _ => {}
    }
    let (n, last_len) = layout(header.raw.len() as u64, total_len, header.signed())?;
    let (_fk, keys) = recover_file_key(&header, identity)?;
    let hh = header.hash();
    let aes = aead::LessSafeKey::new(
        aead::UnboundKey::new(&aead::AES_256_GCM, &keys.aes[..])
            .map_err(|_| Error::Crypto("payload key"))?,
    );
    let mut tag = Kmac::v256(&keys.file_tag[..], KMAC_S_FILE);
    tag.update(&hh);
    let mut buf = Zeroizing::new(vec![0u8; CHUNK_CT_SIZE]);
    let mut meta: Option<Metadata> = None;
    let mut meta_len = 0u64;
    let mut written = 0u64;
    let mut stream_len = 0u64;
    let mut nonzero_padding = 0u8;
    for i in 0..n {
        let len = if i == n - 1 { last_len } else { CHUNK_CT_SIZE };
        src.read_exact(&mut buf[..len])
            .map_err(|e| match e.kind() {
                std::io::ErrorKind::UnexpectedEof => Error::Truncated,
                _ => Error::Io("reading input".into(), e),
            })?;
        tag.update(&buf[..len]);
        let pt = aes
            .open_in_place(
                aead::Nonce::assume_unique_for_key(chunk_nonce(i, i == n - 1)),
                aead::Aad::from(&hh[..]),
                &mut buf[..len],
            )
            .map_err(|_| Error::Chunk(i))?;
        inner_layers(&keys, &header.file_nonce, i, pt, true)?;
        stream_len += pt.len() as u64;
        let data: &[u8] = if i == 0 {
            let (m, used) = Metadata::parse(pt)?;
            meta_len = used as u64;
            meta = Some(m);
            &pt[used..]
        } else {
            &pt[..]
        };
        let size = meta.as_ref().map(|m| m.size).unwrap_or(0);
        let take = (size - written).min(data.len() as u64) as usize;
        out.write_all(&data[..take])
            .map_err(|e| Error::Io("writing output".into(), e))?;
        written += take as u64;
        for b in &data[take..] {
            nonzero_padding |= *b;
        }
    }
    let mut stored = [0u8; FILE_TAG_LEN];
    src.read_exact(&mut stored).map_err(|_| Error::Truncated)?;
    let mut computed = [0u8; FILE_TAG_LEN];
    tag.finalize(&mut computed);
    if !bool::from(computed.ct_eq(&stored)) {
        return Err(Error::FileTag);
    }
    let meta = meta.ok_or(Error::Metadata("missing".into()))?;
    if written != meta.size {
        return Err(Error::Metadata(format!(
            "content length {written} does not match the recorded size"
        )));
    }
    if stream_len != padme(meta_len + meta.size) {
        return Err(Error::Metadata(
            "padding length does not match Padmé".into(),
        ));
    }
    if nonzero_padding != 0 {
        return Err(Error::Metadata("padding bytes are not zero".into()));
    }
    let mut signer_fingerprint = None;
    if !signers.is_empty() {
        let mut block = Zeroizing::new(vec![0u8; SIG_BLOCK_LEN]);
        src.read_exact(&mut block).map_err(|_| Error::Truncated)?;
        let plain = aead::LessSafeKey::new(
            aead::UnboundKey::new(&aead::AES_256_GCM, &keys.sig_block[..])
                .map_err(|_| Error::Crypto("signature-block key"))?,
        )
        .open_in_place(
            aead::Nonce::assume_unique_for_key([0u8; 12]),
            aead::Aad::from(&hh[..]),
            &mut block,
        )
        .map_err(|_| Error::Signature("signature block authentication failed".into()))?;
        let mut got = [0u8; 64];
        got.copy_from_slice(&plain[..64]);
        let p = payload::match_signer(signers, &got, MaxPublic::fingerprint)?;
        let fp = p.fingerprint();
        let sp = p
            .signing
            .as_ref()
            .ok_or(Error::Signature("signer has no signature keys".into()))?;
        let msg = sig_message(&hh, &stored);
        let a = 64 + MLDSA87_SIG_LEN;
        let b = a + SLH_SIG_LEN;
        let v = verify_three(sp, &msg, &plain[64..a], &plain[a..b], &plain[b..]);
        if v != [true; 3] {
            let s = |x: bool| if x { "ok" } else { "FAILED" };
            return Err(Error::Signature(format!(
                "verification failed (ML-DSA-87 {}, SLH-DSA-SHAKE-256s {}, ECDSA P-521 {})",
                s(v[0]),
                s(v[1]),
                s(v[2])
            )));
        }
        signer_fingerprint = Some(fp);
    }
    let mut probe = [0u8; 1];
    if src
        .read(&mut probe)
        .map_err(|e| Error::Io("reading input".into(), e))?
        != 0
    {
        return Err(Error::Malformed(
            "trailing data after the last element".into(),
        ));
    }
    out.flush()
        .map_err(|e| Error::Io("writing output".into(), e))?;
    Ok(Decrypted {
        meta,
        signer_fingerprint,
    })
}

// ---------------------------------------------------------------------------
// Files

pub fn encrypt_file(input: &Path, output: &Path, req: &MaxEncryptRequest<'_>) -> Result<MaxHeader> {
    if fs::symlink_metadata(output).is_ok() {
        return Err(Error::OutputExists(output.to_path_buf()));
    }
    let meta = Metadata::from_path(input)?;
    let mut src = BufReader::with_capacity(
        1 << 20,
        File::open(input).map_err(|e| Error::Io(format!("opening {}", input.display()), e))?,
    );
    let mut out = SafeOutput::create(&payload::parent_dir(output))?;
    let header = encrypt_stream(req, &meta, &mut src, &mut out)?;
    out.commit(output, None)?;
    Ok(header)
}

pub fn decrypt_file(
    input: &Path,
    dest: &Destination,
    identity: &MaxIdentity<'_>,
    signer: Option<&MaxPublic>,
) -> Result<(PathBuf, Decrypted)> {
    decrypt_file_signers(input, dest, identity, signer.as_slice())
}

/// [`decrypt_file`] with any number of candidate signer keys ([`decrypt_stream_signers`]).
pub fn decrypt_file_signers(
    input: &Path,
    dest: &Destination,
    identity: &MaxIdentity<'_>,
    signers: &[&MaxPublic],
) -> Result<(PathBuf, Decrypted)> {
    let f = File::open(input).map_err(|e| Error::Io(format!("opening {}", input.display()), e))?;
    let total = f
        .metadata()
        .map_err(|e| Error::Io("reading input size".into(), e))?
        .len();
    let mut src = BufReader::with_capacity(1 << 20, f);
    let dir = match dest {
        Destination::Dir(d) => d.clone(),
        Destination::File(p) => {
            if fs::symlink_metadata(p).is_ok() {
                return Err(Error::OutputExists(p.clone()));
            }
            payload::parent_dir(p)
        }
    };
    let mut out = SafeOutput::create(&dir)?;
    let d = decrypt_stream_signers(&mut src, total, identity, signers, false, &mut out)?;
    let final_path = match dest {
        Destination::Dir(d2) => d2.join(&d.meta.name),
        Destination::File(p) => p.clone(),
    };
    out.commit(&final_path, d.meta.mtime())?;
    Ok((final_path, d))
}

/// Max secret-key file: the secret bundle encrypted to one Max password stanza.
pub fn write_secret_key_file(
    path: &Path,
    key: &MaxSecret,
    factors: PasswordFactors<'_>,
    params: PasswordParams,
) -> Result<()> {
    let bytes = key.to_bytes();
    let meta = Metadata {
        name: SECRET_KEY_NAME.into(),
        size: bytes.len() as u64,
        mtime_secs: 0,
        mtime_nanos: 0,
    };
    let req = MaxEncryptRequest {
        recipients: vec![MaxRecipient::Password { factors, params }],
        signer: None,
        secret_key_file: true,
    };
    let mut out = SafeOutput::create(&payload::parent_dir(path))?;
    encrypt_stream(&req, &meta, &mut &bytes[..], &mut out)?;
    out.commit(path, None)
}

pub fn read_secret_key_file(path: &Path, factors: PasswordFactors<'_>) -> Result<MaxSecret> {
    let len = fs::metadata(path)
        .map_err(|e| Error::Io(format!("reading {}", path.display()), e))?
        .len();
    if len > 8 * 1024 * 1024 {
        return Err(Error::Malformed("secret key file is too large".into()));
    }
    let data = fs::read(path).map_err(|e| Error::Io(format!("reading {}", path.display()), e))?;
    let mut plain = Zeroizing::new(Vec::with_capacity(128 * 1024));
    let d = decrypt_stream(
        &mut &data[..],
        data.len() as u64,
        &MaxIdentity::Password(factors),
        None,
        true,
        &mut *plain,
    )?;
    if d.meta.name != SECRET_KEY_NAME {
        return Err(Error::Malformed("secret-key file name field".into()));
    }
    MaxSecret::from_bytes(&plain)
}

/// Reads a key file factor, bounded before reading.
pub fn read_keyfile(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    let len = fs::metadata(path)
        .map_err(|e| Error::Io(format!("reading key file {}", path.display()), e))?
        .len();
    if len == 0 || len > MAX_KEYFILE_LEN {
        return Err(Error::Malformed(format!(
            "key file must be 1 byte to {} MiB",
            MAX_KEYFILE_LEN >> 20
        )));
    }
    Ok(Zeroizing::new(fs::read(path).map_err(|e| {
        Error::Io(format!("reading key file {}", path.display()), e)
    })?))
}

pub struct MaxInspection {
    pub header: MaxHeader,
    pub total_len: u64,
    pub chunks: u64,
    pub stream_len: u64,
}

pub fn inspect(path: &Path) -> Result<MaxInspection> {
    let f = File::open(path).map_err(|e| Error::Io(format!("opening {}", path.display()), e))?;
    let total_len = f
        .metadata()
        .map_err(|e| Error::Io("reading size".into(), e))?
        .len();
    let header = parse_header(&mut BufReader::new(f))?;
    let (chunks, last) = layout(header.raw.len() as u64, total_len, header.signed())?;
    let stream_len = (chunks - 1) * CHUNK_SIZE as u64 + (last - TAG_LEN) as u64;
    Ok(MaxInspection {
        header,
        total_len,
        chunks,
        stream_len,
    })
}

/// Reads the profile byte of a pqmax file or key without parsing the rest.
pub fn peek_profile(path: &Path) -> Result<u8> {
    let mut f =
        File::open(path).map_err(|e| Error::Io(format!("opening {}", path.display()), e))?;
    let mut b = [0u8; 11];
    f.read_exact(&mut b).map_err(|e| match e.kind() {
        std::io::ErrorKind::UnexpectedEof => Error::Truncated,
        _ => Error::Io(format!("reading {}", path.display()), e),
    })?;
    f.seek(SeekFrom::Start(0))
        .map_err(|e| Error::Io("seeking".into(), e))?;
    Ok(b[10])
}

/// A public key of either profile (`.pub`, at most 2 MiB).
pub enum AnyPublic {
    Standard(crate::keys::PublicBundle),
    Max(MaxPublic),
}

impl AnyPublic {
    pub fn read(path: &Path) -> Result<Self> {
        let meta =
            fs::metadata(path).map_err(|e| Error::Io(format!("reading {}", path.display()), e))?;
        if meta.len() > 2 * 1024 * 1024 {
            return Err(Error::Malformed("public key file is too large".into()));
        }
        let b = fs::read(path).map_err(|e| Error::Io(format!("reading {}", path.display()), e))?;
        if b.len() >= 12 && b[..8] == crate::keys::PUB_MAGIC && b[10] == Profile::Max.code() {
            Ok(AnyPublic::Max(MaxPublic::from_bytes(&b)?))
        } else {
            Ok(AnyPublic::Standard(crate::keys::PublicBundle::from_bytes(
                &b,
            )?))
        }
    }
    pub fn profile(&self) -> Profile {
        match self {
            AnyPublic::Standard(_) => Profile::Standard,
            AnyPublic::Max(_) => Profile::Max,
        }
    }
    pub fn fingerprint(&self) -> [u8; 64] {
        match self {
            AnyPublic::Standard(p) => p.fingerprint(),
            AnyPublic::Max(p) => p.fingerprint(),
        }
    }
    pub fn can_sign(&self) -> bool {
        match self {
            AnyPublic::Standard(p) => p.signing.is_some(),
            AnyPublic::Max(p) => p.signing.is_some(),
        }
    }
}
