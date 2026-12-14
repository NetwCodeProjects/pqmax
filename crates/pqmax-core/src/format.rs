//! Header and recipient stanzas (SPEC §6.1–6.4, Standard). Byte layout: FORMAT.md §2–§4.
//!
//! The parser is hand-written: every length is fixed or checked against a bound
//! before anything is allocated, unknown values are refused, and nothing here
//! derives a key until the field checks have passed.

use std::io::Read;

use aws_lc_rs::{aead, agreement, digest, hkdf, hmac, kem, pbkdf2};
use zeroize::Zeroizing;

use crate::keys::{PublicBundle, SecretBundle};
use crate::{Error, PBKDF2_MAX_ITERATIONS, PBKDF2_MIN_ITERATIONS, Profile, Result};

/// "PQMAX" 0x1A 0x0A 0x00: printable tag, then bytes that catch text-mode corruption.
pub const MAGIC: [u8; 8] = *b"PQMAX\x1a\n\0";
pub const FORMAT_VERSION: u16 = 1;
pub const FLAG_SIGNED: u8 = 0x01;
pub const FLAG_SECRET_KEY: u8 = 0x02;
const KNOWN_FLAGS: u8 = FLAG_SIGNED | FLAG_SECRET_KEY;
pub const MAX_STANZAS: u16 = 64;
/// At most this many password stanzas per file (FORMAT.md §3.3, §10 choice 7):
/// bounds the PBKDF2 work a hostile file can demand to 4 × the ceiling.
pub const MAX_PASSWORD_STANZAS: usize = 4;

pub const STANZA_PUBKEY_STANDARD: u8 = 0x01;
pub const STANZA_PASSWORD_STANDARD: u8 = 0x02;

pub const MLKEM1024_EK_LEN: usize = 1568;
pub const MLKEM1024_DK_LEN: usize = 3168;
pub const MLKEM1024_CT_LEN: usize = 1568;
pub const P384_PUB_LEN: usize = 97;
pub const P384_SCALAR_LEN: usize = 48;
pub const FILE_KEY_LEN: usize = 64;
pub const WRAPPED_LEN: usize = FILE_KEY_LEN + 16;
pub const PUBKEY_STANZA_LEN: usize = MLKEM1024_CT_LEN + P384_PUB_LEN + WRAPPED_LEN;
pub const PASSWORD_STANZA_LEN: usize = 32 + 4 + WRAPPED_LEN;
pub const HEADER_MAC_LEN: usize = 48;

/// Profile label at the start of every Standard KDF info string.
pub const LABEL_STANDARD: &[u8] = b"pqmax v1 standard";
pub const LABEL_HEADER_MAC: &[u8] = b"pqmax v1 standard header-mac";
pub const LABEL_PAYLOAD: &[u8] = b"pqmax v1 standard payload aes-256-gcm";
pub const LABEL_FILE_TAG: &[u8] = b"pqmax v1 standard file-tag";
pub const LABEL_SIG_BLOCK: &[u8] = b"pqmax v1 standard signature-block";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Stanza {
    PublicKey {
        ct: Vec<u8>,
        eph_pub: Vec<u8>,
        wrapped: Vec<u8>,
    },
    Password {
        salt: [u8; 32],
        iterations: u32,
        wrapped: Vec<u8>,
    },
}

impl Stanza {
    pub fn type_code(&self) -> u8 {
        match self {
            Stanza::PublicKey { .. } => STANZA_PUBKEY_STANDARD,
            Stanza::Password { .. } => STANZA_PASSWORD_STANDARD,
        }
    }
    pub fn type_name(&self) -> &'static str {
        match self {
            Stanza::PublicKey { .. } => "public-key (ML-KEM-1024 + ECDH P-384)",
            Stanza::Password { .. } => "password (PBKDF2-HMAC-SHA-384)",
        }
    }
    fn encode(&self, out: &mut Vec<u8>) {
        out.push(self.type_code());
        match self {
            Stanza::PublicKey {
                ct,
                eph_pub,
                wrapped,
            } => {
                out.extend((PUBKEY_STANZA_LEN as u32).to_be_bytes());
                out.extend(ct);
                out.extend(eph_pub);
                out.extend(wrapped);
            }
            Stanza::Password {
                salt,
                iterations,
                wrapped,
            } => {
                out.extend((PASSWORD_STANZA_LEN as u32).to_be_bytes());
                out.extend(salt);
                out.extend(iterations.to_be_bytes());
                out.extend(wrapped);
            }
        }
    }
}

/// A parsed or freshly built header. `raw` holds every header byte up to and
/// including the MAC; header_hash = SHA-512(raw).
#[derive(Clone, Debug)]
pub struct Header {
    pub profile: Profile,
    pub flags: u8,
    pub file_salt: [u8; 32],
    pub payload_salt: [u8; 32],
    pub stanzas: Vec<Stanza>,
    pub mac: [u8; HEADER_MAC_LEN],
    pub raw: Vec<u8>,
}

impl Header {
    pub fn signed(&self) -> bool {
        self.flags & FLAG_SIGNED != 0
    }
    pub fn is_secret_key(&self) -> bool {
        self.flags & FLAG_SECRET_KEY != 0
    }
    /// Header bytes covered by the MAC (everything before it).
    pub fn mac_input(&self) -> &[u8] {
        &self.raw[..self.raw.len() - HEADER_MAC_LEN]
    }
    pub fn hash(&self) -> [u8; 64] {
        let mut h = [0u8; 64];
        h.copy_from_slice(digest::digest(&digest::SHA512, &self.raw).as_ref());
        h
    }
}

/// Serialises every header field before the MAC.
pub fn encode_header_body(
    profile: Profile,
    flags: u8,
    file_salt: &[u8; 32],
    payload_salt: &[u8; 32],
    stanzas: &[Stanza],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(100 + stanzas.len() * (5 + PUBKEY_STANZA_LEN));
    out.extend(MAGIC);
    out.extend(FORMAT_VERSION.to_be_bytes());
    out.push(profile.code());
    out.push(flags);
    out.extend(file_salt);
    out.extend(payload_salt);
    out.extend((crate::CHUNK_SIZE as u32).to_be_bytes());
    out.extend((stanzas.len() as u16).to_be_bytes());
    for s in stanzas {
        s.encode(&mut out);
    }
    out
}

/// Reads exactly `n` bytes, recording them; a short read is `Truncated`.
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
    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }
    fn u32(&mut self) -> Result<u32> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn arr32(&mut self) -> Result<[u8; 32]> {
        let mut a = [0u8; 32];
        a.copy_from_slice(self.take(32)?);
        Ok(a)
    }
}

/// Parses a header. Checks, in order: magic, version, profile, flags, chunk size,
/// stanza count, each stanza type and exact length, password iteration bounds.
/// No key derivation happens here.
pub fn parse_header<R: Read>(input: &mut R) -> Result<Header> {
    let mut t = Taker {
        inner: input,
        raw: Vec::with_capacity(4096),
    };
    if t.take(MAGIC.len())? != MAGIC {
        return Err(Error::Malformed("magic: not a pqmax file".into()));
    }
    let version = t.u16()?;
    if version != FORMAT_VERSION {
        return Err(Error::Unsupported(format!(
            "format version {version}; this build reads version {FORMAT_VERSION}"
        )));
    }
    let profile = Profile::from_code(t.u8()?)?;
    let flags = t.u8()?;
    if flags & !KNOWN_FLAGS != 0 {
        return Err(Error::Malformed(format!(
            "flags: undefined bits set ({flags:#04x})"
        )));
    }
    let file_salt = t.arr32()?;
    let payload_salt = t.arr32()?;
    let chunk = t.u32()?;
    if chunk as usize != crate::CHUNK_SIZE {
        return Err(Error::Malformed(format!(
            "chunk size {chunk}; version 1 requires {}",
            crate::CHUNK_SIZE
        )));
    }
    let count = t.u16()?;
    if count == 0 || count > MAX_STANZAS {
        return Err(Error::Malformed(format!(
            "stanza count {count}; allowed 1..={MAX_STANZAS}"
        )));
    }
    let mut stanzas = Vec::with_capacity(count as usize);
    let mut password_stanzas = 0usize;
    for i in 0..count {
        let ty = t.u8()?;
        if ty == STANZA_PASSWORD_STANDARD {
            password_stanzas += 1;
            if password_stanzas > MAX_PASSWORD_STANZAS {
                // Refused while parsing, before any key derivation.
                return Err(Error::KdfParams(format!(
                    "header: {password_stanzas} password stanzas (max {MAX_PASSWORD_STANZAS})"
                )));
            }
        }
        let len = t.u32()? as usize;
        let expect = match ty {
            STANZA_PUBKEY_STANDARD => PUBKEY_STANZA_LEN,
            STANZA_PASSWORD_STANDARD => PASSWORD_STANZA_LEN,
            0x11 | 0x12 => {
                return Err(Error::Unsupported(format!(
                    "stanza {i}: Max stanza type {ty:#04x} (milestone M3)"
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
        stanzas.push(match ty {
            STANZA_PUBKEY_STANDARD => Stanza::PublicKey {
                ct: body[..MLKEM1024_CT_LEN].to_vec(),
                eph_pub: body[MLKEM1024_CT_LEN..MLKEM1024_CT_LEN + P384_PUB_LEN].to_vec(),
                wrapped: body[MLKEM1024_CT_LEN + P384_PUB_LEN..].to_vec(),
            },
            _ => {
                let mut salt = [0u8; 32];
                salt.copy_from_slice(&body[..32]);
                let iterations = u32::from_be_bytes([body[32], body[33], body[34], body[35]]);
                check_iterations(iterations).map_err(|e| match e {
                    Error::KdfParams(m) => Error::KdfParams(format!("stanza {i}: {m}")),
                    other => other,
                })?;
                Stanza::Password {
                    salt,
                    iterations,
                    wrapped: body[36..].to_vec(),
                }
            }
        });
    }
    if flags & FLAG_SECRET_KEY != 0
        && stanzas
            .iter()
            .any(|s| !matches!(s, Stanza::Password { .. }))
    {
        return Err(Error::Malformed(
            "secret-key file: only password stanzas are allowed".into(),
        ));
    }
    let mut mac = [0u8; HEADER_MAC_LEN];
    mac.copy_from_slice(t.take(HEADER_MAC_LEN)?);
    Ok(Header {
        profile,
        flags,
        file_salt,
        payload_salt,
        stanzas,
        mac,
        raw: t.raw,
    })
}

/// Iteration count must lie in [floor, ceiling] (FORMAT.md §3.3). Checked by the
/// parser before any PBKDF2 call and by the encoder before writing.
pub fn check_iterations(iterations: u32) -> Result<()> {
    if iterations < PBKDF2_MIN_ITERATIONS {
        return Err(Error::KdfParams(format!(
            "iterations {iterations} below the floor {PBKDF2_MIN_ITERATIONS}"
        )));
    }
    if iterations > PBKDF2_MAX_ITERATIONS {
        return Err(Error::KdfParams(format!(
            "iterations {iterations} above the ceiling {PBKDF2_MAX_ITERATIONS}"
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Key schedule

struct Len(usize);
impl hkdf::KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

fn hkdf_sha384_into(salt: &[u8], ikm: &[u8], info: &[&[u8]], out: &mut [u8]) -> Result<()> {
    let prk = hkdf::Salt::new(hkdf::HKDF_SHA384, salt).extract(ikm);
    prk.expand(info, Len(out.len()))
        .and_then(|okm| okm.fill(out))
        .map_err(|_| Error::Crypto("HKDF-SHA-384"))
}

/// IKM for the Standard public-key stanza: the CNSA-approved ML-KEM secret first,
/// then ECDH (SP 800-56C Rev. 2 hybrid form, SPEC §3, R12).
pub fn kem_ikm(ss_mlkem: &[u8], ss_ecdh: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(ss_mlkem.len() + ss_ecdh.len()));
    ikm.extend_from_slice(ss_mlkem);
    ikm.extend_from_slice(ss_ecdh);
    ikm
}

/// info = profile label ‖ SHA-512(ct_mlkem ‖ ephemeral public key) ‖ recipient fingerprint.
pub fn kem_info(ct: &[u8], eph_pub: &[u8], fingerprint: &[u8; 64]) -> Vec<u8> {
    let mut ctx = digest::Context::new(&digest::SHA512);
    ctx.update(ct);
    ctx.update(eph_pub);
    let mut info = Vec::with_capacity(LABEL_STANDARD.len() + 128);
    info.extend_from_slice(LABEL_STANDARD);
    info.extend_from_slice(ctx.finish().as_ref());
    info.extend_from_slice(fingerprint);
    info
}

/// KEK = HKDF-SHA-384(salt = file salt, IKM, info, 32 bytes).
pub fn kem_kek(file_salt: &[u8; 32], ikm: &[u8], info: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let mut kek = Zeroizing::new([0u8; 32]);
    hkdf_sha384_into(file_salt, ikm, &[info], &mut kek[..])?;
    Ok(kek)
}

/// PK = PBKDF2-HMAC-SHA-384(passphrase, salt, iterations, 32 bytes). Refuses
/// counts outside the bounds before running.
pub fn password_key(
    passphrase: &[u8],
    salt: &[u8; 32],
    iterations: u32,
) -> Result<Zeroizing<[u8; 32]>> {
    check_iterations(iterations)?;
    #[cfg(feature = "fuzzing")]
    crate::fuzz::note_password_kdf();
    let mut pk = Zeroizing::new([0u8; 32]);
    let n = std::num::NonZeroU32::new(iterations).ok_or(Error::Crypto("iterations"))?;
    pbkdf2::derive(pbkdf2::PBKDF2_HMAC_SHA384, n, salt, passphrase, &mut pk[..]);
    Ok(pk)
}

/// PBKDF2 without the bounds check: only for measuring speed in calibration.
pub(crate) fn password_key_unchecked(
    passphrase: &[u8],
    salt: &[u8; 32],
    iterations: u32,
) -> Zeroizing<[u8; 32]> {
    let mut pk = Zeroizing::new([0u8; 32]);
    if let Some(n) = std::num::NonZeroU32::new(iterations) {
        pbkdf2::derive(pbkdf2::PBKDF2_HMAC_SHA384, n, salt, passphrase, &mut pk[..]);
    }
    pk
}

/// AES-256-GCM(key, nonce = 0, aad = empty) over the 64-byte file key. Each
/// wrapping key is used exactly once (fresh KEM secret or fresh salt).
pub fn wrap_file_key(key: &[u8; 32], fk: &[u8; FILE_KEY_LEN]) -> Result<Vec<u8>> {
    let k = aead::LessSafeKey::new(
        aead::UnboundKey::new(&aead::AES_256_GCM, key).map_err(|_| Error::Crypto("wrap key"))?,
    );
    let mut buf = fk.to_vec();
    k.seal_in_place_append_tag(
        aead::Nonce::assume_unique_for_key([0u8; 12]),
        aead::Aad::empty(),
        &mut buf,
    )
    .map_err(|_| Error::Crypto("AES-256-GCM wrap"))?;
    Ok(buf)
}

pub fn unwrap_file_key(key: &[u8; 32], wrapped: &[u8]) -> Option<Zeroizing<[u8; FILE_KEY_LEN]>> {
    let k = aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_256_GCM, key).ok()?);
    let mut buf = Zeroizing::new(wrapped.to_vec());
    let pt = k
        .open_in_place(
            aead::Nonce::assume_unique_for_key([0u8; 12]),
            aead::Aad::empty(),
            &mut buf,
        )
        .ok()?;
    if pt.len() != FILE_KEY_LEN {
        return None;
    }
    let mut fk = Zeroizing::new([0u8; FILE_KEY_LEN]);
    fk.copy_from_slice(pt);
    Some(fk)
}

/// Builds a public-key stanza for one recipient (SPEC §6.2).
pub fn seal_pubkey_stanza(
    fk: &[u8; FILE_KEY_LEN],
    file_salt: &[u8; 32],
    to: &PublicBundle,
) -> Result<Stanza> {
    let ek = kem::EncapsulationKey::new(&kem::ML_KEM_1024, &to.mlkem_ek)
        .map_err(|_| Error::BadKey("ML-KEM-1024 encapsulation key length".into()))?;
    // FIPS 203 §7.2 input checks run inside encapsulate (aws-lc-rs `new` checks length only).
    let (ct, ss_mlkem) = ek
        .encapsulate()
        .map_err(|_| Error::BadKey("ML-KEM-1024 encapsulation key failed validation".into()))?;
    let eph = agreement::PrivateKey::generate(&agreement::ECDH_P384)
        .map_err(|_| Error::Crypto("ECDH key generation"))?;
    let eph_pub = eph
        .compute_public_key()
        .map_err(|_| Error::Crypto("ECDH public key"))?
        .as_ref()
        .to_vec();
    let ss_ecdh = agreement::agree(
        &eph,
        agreement::UnparsedPublicKey::new(&agreement::ECDH_P384, &to.ecdh_pub),
        Error::BadKey("ECDH P-384 public key failed validation".into()),
        |z| Ok(Zeroizing::new(z.to_vec())),
    )?;
    let ikm = kem_ikm(ss_mlkem.as_ref(), &ss_ecdh);
    let info = kem_info(ct.as_ref(), &eph_pub, &to.fingerprint());
    let kek = kem_kek(file_salt, &ikm, &info)?;
    Ok(Stanza::PublicKey {
        ct: ct.as_ref().to_vec(),
        eph_pub,
        wrapped: wrap_file_key(&kek, fk)?,
    })
}

/// Tries to open a public-key stanza with `me`. `None` means "not for this key".
pub fn open_pubkey_stanza(
    stanza: &Stanza,
    file_salt: &[u8; 32],
    me: &SecretBundle,
) -> Option<Zeroizing<[u8; FILE_KEY_LEN]>> {
    let Stanza::PublicKey {
        ct,
        eph_pub,
        wrapped,
    } = stanza
    else {
        return None;
    };
    let dk = kem::DecapsulationKey::new(&kem::ML_KEM_1024, &me.mlkem_dk).ok()?;
    let ss_mlkem = dk.decapsulate(kem::Ciphertext::from(&ct[..])).ok()?;
    let d = agreement::PrivateKey::from_private_key(&agreement::ECDH_P384, &me.ecdh_d).ok()?;
    let ss_ecdh = agreement::agree(
        &d,
        agreement::UnparsedPublicKey::new(&agreement::ECDH_P384, eph_pub),
        (),
        |z| Ok(Zeroizing::new(z.to_vec())),
    )
    .ok()?;
    let ikm = kem_ikm(ss_mlkem.as_ref(), &ss_ecdh);
    let info = kem_info(ct, eph_pub, &me.public.fingerprint());
    let kek = kem_kek(file_salt, &ikm, &info).ok()?;
    unwrap_file_key(&kek, wrapped)
}

pub fn seal_password_stanza(
    fk: &[u8; FILE_KEY_LEN],
    passphrase: &[u8],
    iterations: u32,
) -> Result<Stanza> {
    check_iterations(iterations)?;
    let mut salt = [0u8; 32];
    crate::random_fill(&mut salt)?;
    let pk = password_key(passphrase, &salt, iterations)?;
    Ok(Stanza::Password {
        salt,
        iterations,
        wrapped: wrap_file_key(&pk, fk)?,
    })
}

pub fn open_password_stanza(
    stanza: &Stanza,
    passphrase: &[u8],
) -> Result<Option<Zeroizing<[u8; FILE_KEY_LEN]>>> {
    let Stanza::Password {
        salt,
        iterations,
        wrapped,
    } = stanza
    else {
        return Ok(None);
    };
    let pk = password_key(passphrase, salt, *iterations)?;
    Ok(unwrap_file_key(&pk, wrapped))
}

/// Keys derived from the file key (SPEC §6.4): HKDF-SHA-384, salt = payload salt,
/// one label per key.
pub struct FileKeys {
    pub header_mac: Zeroizing<[u8; 48]>,
    pub payload: Zeroizing<[u8; 32]>,
    pub file_tag: Zeroizing<[u8; 48]>,
    pub sig_block: Zeroizing<[u8; 32]>,
}

impl FileKeys {
    pub fn derive(fk: &[u8; FILE_KEY_LEN], payload_salt: &[u8; 32]) -> Result<Self> {
        let mut k = FileKeys {
            header_mac: Zeroizing::new([0u8; 48]),
            payload: Zeroizing::new([0u8; 32]),
            file_tag: Zeroizing::new([0u8; 48]),
            sig_block: Zeroizing::new([0u8; 32]),
        };
        hkdf_sha384_into(payload_salt, fk, &[LABEL_HEADER_MAC], &mut k.header_mac[..])?;
        hkdf_sha384_into(payload_salt, fk, &[LABEL_PAYLOAD], &mut k.payload[..])?;
        hkdf_sha384_into(payload_salt, fk, &[LABEL_FILE_TAG], &mut k.file_tag[..])?;
        hkdf_sha384_into(payload_salt, fk, &[LABEL_SIG_BLOCK], &mut k.sig_block[..])?;
        Ok(k)
    }
    pub fn header_mac_key(&self) -> hmac::Key {
        hmac::Key::new(hmac::HMAC_SHA384, &self.header_mac[..])
    }
}

/// Opens the file key from any stanza the identity can open, then verifies the
/// header MAC under it. Tries every stanza; fails only after all fail.
pub fn recover_file_key(
    header: &Header,
    identity: &crate::payload::Identity<'_>,
) -> Result<(Zeroizing<[u8; FILE_KEY_LEN]>, FileKeys)> {
    for s in &header.stanzas {
        let fk = match identity {
            crate::payload::Identity::Secret(me) => open_pubkey_stanza(s, &header.file_salt, me),
            crate::payload::Identity::Passphrase(p) => open_password_stanza(s, p)?,
        };
        if let Some(fk) = fk {
            let keys = FileKeys::derive(&fk, &header.payload_salt)?;
            hmac::verify(&keys.header_mac_key(), header.mac_input(), &header.mac)
                .map_err(|_| Error::HeaderAuth)?;
            return Ok((fk, keys));
        }
    }
    Err(Error::NoKey)
}
