//! Key-pair bundles (SPEC §5, Standard). Canonical encodings: FORMAT.md §5.
//!
//! Public bundle: every KEM public key of the profile, plus the signature public
//! keys when the key pair can sign. Fingerprint = SHA3-512 of the canonical bytes.
//! The secret bundle is only ever written inside a pqmax secret-key file, which
//! is a pqmax file encrypted to a password stanza (FORMAT.md §5.3).

use aws_lc_rs::encoding::AsBigEndian;
use aws_lc_rs::signature::KeyPair;
use aws_lc_rs::{agreement, digest, kem, signature};
use zeroize::Zeroizing;

use crate::format::{MLKEM1024_DK_LEN, MLKEM1024_EK_LEN, P384_PUB_LEN, P384_SCALAR_LEN};
use crate::{Error, Profile, Result};

pub const PUB_MAGIC: [u8; 8] = *b"PQMAXPUB";
pub const SEC_MAGIC: [u8; 8] = *b"PQMAXSEC";
pub const BUNDLE_VERSION: u16 = 1;
pub const BUNDLE_FLAG_SIGNING: u8 = 0x01;
pub const MLDSA87_PK_LEN: usize = 2592;
pub const MLDSA87_SIG_LEN: usize = 4627;
pub const MLDSA87_SEED_LEN: usize = 32;
pub const ECDSA_P384_SIG_LEN: usize = 96;
const PUB_PREFIX_LEN: usize = 12;
pub const PUB_LEN_STANDARD: usize = PUB_PREFIX_LEN + MLKEM1024_EK_LEN + P384_PUB_LEN;
pub const PUB_LEN_STANDARD_SIGNING: usize = PUB_LEN_STANDARD + MLDSA87_PK_LEN + P384_PUB_LEN;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SigningPublic {
    pub mldsa_pk: Vec<u8>,
    pub ecdsa_pub: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicBundle {
    pub profile: Profile,
    pub mlkem_ek: Vec<u8>,
    pub ecdh_pub: Vec<u8>,
    pub signing: Option<SigningPublic>,
}

impl PublicBundle {
    /// magic ‖ version u16 ‖ profile u8 ‖ flags u8 ‖ ML-KEM ek ‖ ECDH pub ‖ [ML-DSA pk ‖ ECDSA pub]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(PUB_LEN_STANDARD_SIGNING);
        out.extend(PUB_MAGIC);
        out.extend(BUNDLE_VERSION.to_be_bytes());
        out.push(self.profile.code());
        out.push(if self.signing.is_some() {
            BUNDLE_FLAG_SIGNING
        } else {
            0
        });
        out.extend(&self.mlkem_ek);
        out.extend(&self.ecdh_pub);
        if let Some(s) = &self.signing {
            out.extend(&s.mldsa_pk);
            out.extend(&s.ecdsa_pub);
        }
        out
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        if b.len() < PUB_PREFIX_LEN || b[..8] != PUB_MAGIC {
            return Err(Error::Malformed(
                "public key: magic (not a pqmax public key)".into(),
            ));
        }
        let version = u16::from_be_bytes([b[8], b[9]]);
        if version != BUNDLE_VERSION {
            return Err(Error::Unsupported(format!("public key version {version}")));
        }
        let profile = Profile::from_code(b[10])?;
        let flags = b[11];
        if flags & !BUNDLE_FLAG_SIGNING != 0 {
            return Err(Error::Malformed(format!("public key flags {flags:#04x}")));
        }
        let signing = flags & BUNDLE_FLAG_SIGNING != 0;
        let want = if signing {
            PUB_LEN_STANDARD_SIGNING
        } else {
            PUB_LEN_STANDARD
        };
        if b.len() != want {
            return Err(Error::Malformed(format!(
                "public key length {} (expected {want})",
                b.len()
            )));
        }
        let mut at = PUB_PREFIX_LEN;
        let mut take = |n: usize| {
            let s = b[at..at + n].to_vec();
            at += n;
            s
        };
        let mlkem_ek = take(MLKEM1024_EK_LEN);
        let ecdh_pub = take(P384_PUB_LEN);
        let signing = signing.then(|| SigningPublic {
            mldsa_pk: take(MLDSA87_PK_LEN),
            ecdsa_pub: take(P384_PUB_LEN),
        });
        for (name, p) in [("ECDH P-384", &ecdh_pub)]
            .into_iter()
            .chain(signing.iter().map(|s| ("ECDSA P-384", &s.ecdsa_pub)))
        {
            if p[0] != 0x04 {
                return Err(Error::Malformed(format!(
                    "public key: {name} point is not uncompressed"
                )));
            }
        }
        Ok(PublicBundle {
            profile,
            mlkem_ek,
            ecdh_pub,
            signing,
        })
    }

    /// SHA3-512 of the canonical bundle (SPEC §5).
    pub fn fingerprint(&self) -> [u8; 64] {
        let mut f = [0u8; 64];
        f.copy_from_slice(digest::digest(&digest::SHA3_512, &self.to_bytes()).as_ref());
        f
    }
}

/// 128 lowercase hex characters.
pub fn fingerprint_hex(fp: &[u8; 64]) -> String {
    crate::hex(fp)
}

/// The first 32 hex characters in groups of 4, separated by spaces.
pub fn fingerprint_short(fp: &[u8; 64]) -> String {
    let h = crate::hex(&fp[..16]);
    h.as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).unwrap_or(""))
        .collect::<Vec<_>>()
        .join(" ")
}

pub struct SigningSecret {
    pub mldsa_seed: Zeroizing<Vec<u8>>,
    pub ecdsa_d: Zeroizing<Vec<u8>>,
}

pub struct SecretBundle {
    pub public: PublicBundle,
    pub mlkem_dk: Zeroizing<Vec<u8>>,
    pub ecdh_d: Zeroizing<Vec<u8>>,
    pub signing: Option<SigningSecret>,
}

impl SecretBundle {
    /// Generates a Standard key pair with the AWS-LC generator.
    pub fn generate(profile: Profile, signing: bool) -> Result<Self> {
        if profile != Profile::Standard {
            return Err(Error::Unsupported(
                "SecretBundle holds Standard keys; Max key pairs are pqmax_core::max::MaxSecret"
                    .into(),
            ));
        }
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
        let ecdh = agreement::PrivateKey::generate(&agreement::ECDH_P384)
            .map_err(|_| Error::Crypto("ECDH keygen"))?;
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
        let (signing_pub, signing_sec) = if signing {
            let mut seed = Zeroizing::new(vec![0u8; MLDSA87_SEED_LEN]);
            crate::random_fill(&mut seed)?;
            let ml = signature::PqdsaKeyPair::from_seed(&signature::ML_DSA_87_SIGNING, &seed)
                .map_err(|_| Error::Crypto("ML-DSA-87 keygen"))?;
            let ec = signature::EcdsaKeyPair::generate(&signature::ECDSA_P384_SHA384_FIXED_SIGNING)
                .map_err(|_| Error::Crypto("ECDSA keygen"))?;
            let ecdsa_d = Zeroizing::new(
                ec.private_key()
                    .as_be_bytes()
                    .map_err(|_| Error::Crypto("ECDSA export"))?
                    .as_ref()
                    .to_vec(),
            );
            (
                Some(SigningPublic {
                    mldsa_pk: ml.public_key().as_ref().to_vec(),
                    ecdsa_pub: ec.public_key().as_ref().to_vec(),
                }),
                Some(SigningSecret {
                    mldsa_seed: seed,
                    ecdsa_d,
                }),
            )
        } else {
            (None, None)
        };
        Ok(SecretBundle {
            public: PublicBundle {
                profile,
                mlkem_ek,
                ecdh_pub,
                signing: signing_pub,
            },
            mlkem_dk,
            ecdh_d,
            signing: signing_sec,
        })
    }

    /// magic ‖ version u16 ‖ public-bundle length u32 ‖ public bundle ‖ ML-KEM dk ‖
    /// ECDH scalar ‖ [ML-DSA seed ‖ ECDSA scalar]
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let public = self.public.to_bytes();
        let mut out = Zeroizing::new(Vec::with_capacity(
            14 + public.len() + MLKEM1024_DK_LEN + 128,
        ));
        out.extend(SEC_MAGIC);
        out.extend(BUNDLE_VERSION.to_be_bytes());
        out.extend((public.len() as u32).to_be_bytes());
        out.extend(&public);
        out.extend(self.mlkem_dk.iter());
        out.extend(self.ecdh_d.iter());
        if let Some(s) = &self.signing {
            out.extend(s.mldsa_seed.iter());
            out.extend(s.ecdsa_d.iter());
        }
        out
    }

    /// Parses and cross-checks a secret bundle: every secret must match the public
    /// key stored with it.
    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        let bad = |m: &str| Error::Malformed(format!("secret key: {m}"));
        if b.len() < 14 || b[..8] != SEC_MAGIC {
            return Err(bad("magic"));
        }
        if u16::from_be_bytes([b[8], b[9]]) != BUNDLE_VERSION {
            return Err(Error::Unsupported("secret key version".into()));
        }
        let plen = u32::from_be_bytes([b[10], b[11], b[12], b[13]]) as usize;
        if plen != PUB_LEN_STANDARD && plen != PUB_LEN_STANDARD_SIGNING {
            return Err(bad("public-bundle length"));
        }
        if b.len() < 14 + plen {
            return Err(bad("length"));
        }
        let public = PublicBundle::from_bytes(&b[14..14 + plen])?;
        let rest = &b[14 + plen..];
        let want = MLKEM1024_DK_LEN
            + P384_SCALAR_LEN
            + if public.signing.is_some() {
                MLDSA87_SEED_LEN + P384_SCALAR_LEN
            } else {
                0
            };
        if rest.len() != want {
            return Err(bad("length"));
        }
        let mlkem_dk = Zeroizing::new(rest[..MLKEM1024_DK_LEN].to_vec());
        let ecdh_d =
            Zeroizing::new(rest[MLKEM1024_DK_LEN..MLKEM1024_DK_LEN + P384_SCALAR_LEN].to_vec());
        let signing = public.signing.as_ref().map(|_| {
            let s = &rest[MLKEM1024_DK_LEN + P384_SCALAR_LEN..];
            SigningSecret {
                mldsa_seed: Zeroizing::new(s[..MLDSA87_SEED_LEN].to_vec()),
                ecdsa_d: Zeroizing::new(s[MLDSA87_SEED_LEN..].to_vec()),
            }
        });
        let sb = SecretBundle {
            public,
            mlkem_dk,
            ecdh_d,
            signing,
        };
        sb.check_consistency()?;
        Ok(sb)
    }

    fn check_consistency(&self) -> Result<()> {
        let bad =
            |m: &str| Error::Malformed(format!("secret key does not match its public key: {m}"));
        // FIPS 203: dk = dk_pke (1536) ‖ ek (1568) ‖ H(ek) ‖ z
        if self.mlkem_dk[1536..1536 + MLKEM1024_EK_LEN] != self.public.mlkem_ek[..] {
            return Err(bad("ML-KEM-1024"));
        }
        let ecdh = agreement::PrivateKey::from_private_key(&agreement::ECDH_P384, &self.ecdh_d)
            .map_err(|_| bad("ECDH scalar"))?;
        if ecdh.compute_public_key().map_err(|_| bad("ECDH"))?.as_ref() != &self.public.ecdh_pub[..]
        {
            return Err(bad("ECDH P-384"));
        }
        if let (Some(s), Some(p)) = (&self.signing, &self.public.signing) {
            let ml = self.mldsa()?;
            if ml.public_key().as_ref() != &p.mldsa_pk[..] {
                return Err(bad("ML-DSA-87"));
            }
            signature::EcdsaKeyPair::from_private_key_and_public_key(
                &signature::ECDSA_P384_SHA384_FIXED_SIGNING,
                &s.ecdsa_d,
                &p.ecdsa_pub,
            )
            .map_err(|_| bad("ECDSA P-384"))?;
        }
        Ok(())
    }

    pub(crate) fn mldsa(&self) -> Result<signature::PqdsaKeyPair> {
        let s = self.signing.as_ref().ok_or(Error::Signature(
            "this key pair cannot sign (generate it with --sign)".into(),
        ))?;
        signature::PqdsaKeyPair::from_seed(&signature::ML_DSA_87_SIGNING, &s.mldsa_seed)
            .map_err(|_| Error::Crypto("ML-DSA-87 key"))
    }

    pub(crate) fn ecdsa(&self) -> Result<signature::EcdsaKeyPair> {
        let (s, p) = match (&self.signing, &self.public.signing) {
            (Some(s), Some(p)) => (s, p),
            _ => {
                return Err(Error::Signature(
                    "this key pair cannot sign (generate it with --sign)".into(),
                ));
            }
        };
        signature::EcdsaKeyPair::from_private_key_and_public_key(
            &signature::ECDSA_P384_SHA384_FIXED_SIGNING,
            &s.ecdsa_d,
            &p.ecdsa_pub,
        )
        .map_err(|_| Error::Crypto("ECDSA key"))
    }
}
