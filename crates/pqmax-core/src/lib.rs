//! pqmax core: file format, key bundles, key derivation and the chunked payload.
//!
//! Version 1 implements the **Standard** profile (SPEC §3): ML-KEM-1024 + ECDH
//! P-384, HKDF-SHA-384, AES-256-GCM key wrap and chunks, HMAC-SHA-384 header MAC
//! and file tag, optional ML-DSA-87 + ECDSA P-384 signatures, PBKDF2-HMAC-SHA-384
//! password stanzas. Every primitive comes from aws-lc-rs (`fips` feature): AWS-LC
//! FIPS-branch 4.3.0 in FIPS mode; not a CMVP-validated configuration on this PC;
//! ML-DSA-87 is not an approved service. The byte layout is in FORMAT.md.
//!
//! The **Max** profile (M3, `max` and `pqc`) adds FrodoKEM-1344-SHAKE, Classic
//! McEliece-8192128, HQC-256 and SLH-DSA-SHAKE-256s from liboqs and XChaCha20,
//! Serpent-256, Argon2id and KMAC256 from RustCrypto/tiny-keccak; these extra
//! algorithms claim no FIPS credit. HQC-256 is an uncredited extra layer with
//! CVE-2025-52473 documented (owner decision, msg 274; docs/HQC-CVE-REVIEW.md).
#![forbid(unsafe_code)]

pub mod format;
#[cfg(feature = "fuzzing")]
pub mod fuzz;
pub mod keys;
pub mod max;
pub mod payload;
pub mod pqc;
pub mod wordlist;

use std::fmt;
use std::path::PathBuf;

/// Plaintext bytes per chunk (SPEC §6.1, fixed in version 1).
pub const CHUNK_SIZE: usize = 65_536;
/// AES-256-GCM tag length.
pub const TAG_LEN: usize = 16;
/// Ciphertext bytes of a full chunk.
pub const CHUNK_CT_SIZE: usize = CHUNK_SIZE + TAG_LEN;
/// PBKDF2-HMAC-SHA-384 iteration floor (SPEC §3).
pub const PBKDF2_MIN_ITERATIONS: u32 = 600_000;
/// PBKDF2 iteration ceiling (FORMAT.md §3.3): bounds the work a tampered or
/// hostile file can demand before any key derivation runs.
pub const PBKDF2_MAX_ITERATIONS: u32 = 1 << 26;
/// Minimum passphrase length in characters (SPEC §3, Standard).
pub const MIN_PASSPHRASE_CHARS: usize = 20;

/// Claim wording required by the owner (2026-12-14) wherever FIPS is mentioned.
pub const FIPS_CLAIM: &str = "AWS-LC FIPS-branch 4.3.0 in FIPS mode; not a CMVP-validated configuration on this PC; ML-DSA-87 is not an approved service";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Profile {
    Standard,
    Max,
}

impl Profile {
    pub fn code(self) -> u8 {
        match self {
            Profile::Standard => 1,
            Profile::Max => 2,
        }
    }
    pub fn from_code(c: u8) -> Result<Self> {
        match c {
            1 => Ok(Profile::Standard),
            2 => Err(Error::Unsupported(
                "profile Max: this is the Standard reader; Max files and keys go to pqmax_core::max (pqmax does this by itself)".into(),
            )),
            other => Err(Error::Malformed(format!(
                "profile byte {other:#04x} is not defined"
            ))),
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Profile::Standard => "standard",
            Profile::Max => "max",
        }
    }
}

/// Every failure pqmax reports. Messages name the failed part and never contain
/// key material, passphrases or plaintext.
#[derive(Debug)]
pub enum Error {
    Io(String, std::io::Error),
    /// A field failed a structural check; the message names the field.
    Malformed(String),
    Unsupported(String),
    /// Stored KDF parameters outside the floor/ceiling.
    KdfParams(String),
    /// No recipient stanza could be unwrapped with the supplied key or passphrase.
    NoKey,
    /// A public key failed validation when used (for example an invalid ML-KEM key).
    BadKey(String),
    HeaderAuth,
    Chunk(u64),
    FileTag,
    Metadata(String),
    Signature(String),
    Truncated,
    OutputExists(PathBuf),
    Passphrase(String),
    Crypto(&'static str),
}

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    /// Process exit code for each failure class (FORMAT.md §7).
    pub fn exit_code(&self) -> i32 {
        match self {
            Error::Io(..) => 3,
            Error::Malformed(_) | Error::Unsupported(_) | Error::Truncated => 4,
            Error::KdfParams(_) => 5,
            Error::NoKey | Error::BadKey(_) => 6,
            Error::HeaderAuth | Error::Chunk(_) | Error::FileTag | Error::Metadata(_) => 7,
            Error::Signature(_) => 8,
            Error::OutputExists(_) => 9,
            Error::Passphrase(_) => 10,
            Error::Crypto(_) => 11,
        }
    }
    pub(crate) fn io(context: impl Into<String>) -> impl FnOnce(std::io::Error) -> Error {
        let c = context.into();
        move |e| Error::Io(c, e)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(c, e) => write!(f, "{c}: {e}"),
            Error::Malformed(m) => write!(f, "malformed input: {m}"),
            Error::Unsupported(m) => write!(f, "unsupported: {m}"),
            Error::KdfParams(m) => write!(f, "password stanza refused: {m}"),
            Error::NoKey => write!(
                f,
                "key: no recipient stanza opens with the supplied key or passphrase"
            ),
            Error::BadKey(m) => write!(f, "key rejected: {m}"),
            Error::HeaderAuth => write!(
                f,
                "header: authentication failed (header modified or wrong file key)"
            ),
            Error::Chunk(n) => write!(
                f,
                "chunk {n}: authentication failed (file modified, reordered, truncated or extended)"
            ),
            Error::FileTag => write!(
                f,
                "file tag: authentication failed (chunks modified, dropped or reordered)"
            ),
            Error::Metadata(m) => write!(f, "metadata: {m}"),
            Error::Signature(m) => write!(f, "signature: {m}"),
            Error::Truncated => write!(f, "file is truncated"),
            Error::OutputExists(p) => write!(f, "output exists: {}", p.display()),
            Error::Passphrase(m) => write!(f, "passphrase: {m}"),
            Error::Crypto(m) => write!(f, "cryptographic library failure: {m}"),
        }
    }
}

impl std::error::Error for Error {}

/// Fills `buf` from the AWS-LC generator (SPEC §3: Standard randomness).
pub fn random_fill(buf: &mut [u8]) -> Result<()> {
    aws_lc_rs::rand::fill(buf).map_err(|_| Error::Crypto("random generator"))
}

/// Confirms the linked AWS-LC module reports FIPS mode. Called before any operation.
pub fn require_fips() -> Result<()> {
    aws_lc_rs::try_fips_mode().map_err(|_| Error::Crypto("AWS-LC is not in FIPS mode"))
}

pub fn hex(b: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push(H[(x >> 4) as usize] as char);
        s.push(H[(x & 15) as usize] as char);
    }
    s
}
