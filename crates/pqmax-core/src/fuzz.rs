//! Fuzz entry points (SPEC §9.6). Compiled only with the `fuzzing` feature, which
//! the shipped binary never enables; `pqmax/fuzz` (cargo-fuzz, not a workspace
//! member) calls exactly one function here per target. Safe code only: this
//! module lives under the crate's `#![forbid(unsafe_code)]`.
//!
//! Every entry returns normally on any input. A panic, overflow, out-of-bounds
//! access, hang or runaway allocation is a finding. No entry ever derives a
//! password key: the decrypt target holds public-key identities only, and
//! [`decrypt`] asserts after each input that the Argon2id/PBKDF2 counter is 0.

use std::io::Write;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::keys::{PublicBundle, SecretBundle};
use crate::max::{self, MaxIdentity, MaxPublic, MaxSecret};
use crate::payload::{self, Identity, Metadata};
use crate::{Profile, format};

static PASSWORD_KDF_CALLS: AtomicU64 = AtomicU64::new(0);

/// Called by both profiles' password-key derivations (feature `fuzzing` only).
pub(crate) fn note_password_kdf() {
    PASSWORD_KDF_CALLS.fetch_add(1, Ordering::Relaxed);
}

/// How many password-key derivations (Argon2id or PBKDF2) ran in this process.
pub fn password_kdf_calls() -> u64 {
    PASSWORD_KDF_CALLS.load(Ordering::Relaxed)
}

/// Header parser of both profiles (FORMAT.md §2, §13).
pub fn header(data: &[u8]) {
    let _ = format::parse_header(&mut &data[..]);
    let _ = max::parse_header(&mut &data[..]);
}

/// Fixed header prefix for the stanza target: magic ‖ version ‖ profile ‖ flags ‖
/// salts (‖ Max file nonce) ‖ chunk size; the stanza count and stanzas follow.
fn stanza_prefix(profile: Profile, flags: u8) -> Vec<u8> {
    let mut h = Vec::with_capacity(128);
    h.extend(format::MAGIC);
    h.extend(format::FORMAT_VERSION.to_be_bytes());
    h.push(profile.code());
    h.push(flags);
    h.extend([0x11u8; 32]);
    h.extend([0x22u8; 32]);
    if profile == Profile::Max {
        h.extend([0x33u8; 16]);
    }
    h.extend((crate::CHUNK_SIZE as u32).to_be_bytes());
    h
}

/// Stanza parsers: `data[0]` picks the profile (bit 0) and the secret-key flag
/// (bit 1); `data[1] % 5` is the stanza count (0 tests the count check); the rest
/// is the stanza bytes, followed by whatever the fuzzer leaves for the MACs.
pub fn stanza(data: &[u8]) {
    if data.len() < 2 {
        return;
    }
    let profile = if data[0] & 1 == 0 {
        Profile::Standard
    } else {
        Profile::Max
    };
    let flags = if data[0] & 2 != 0 {
        format::FLAG_SECRET_KEY
    } else {
        0
    };
    let mut h = stanza_prefix(profile, flags);
    h.extend(u16::from(data[1] % 5).to_be_bytes());
    h.extend(&data[2..]);
    match profile {
        Profile::Standard => {
            let _ = format::parse_header(&mut &h[..]);
        }
        Profile::Max => {
            let _ = max::parse_header(&mut &h[..]);
        }
    }
}

/// Payload metadata record (FORMAT.md §6) and the stored-name check.
pub fn metadata(data: &[u8]) {
    if let Ok((m, used)) = Metadata::parse(data) {
        assert!(used <= data.len(), "metadata consumed past its input");
        assert_eq!(
            Metadata::parse(&m.encode()).map(|(_, u)| u).ok(),
            Some(used),
            "accepted metadata does not re-encode to the same length"
        );
    }
}

/// Key-file parsers: `data[0] % 4` picks Standard public bundle, Max public
/// bundle, Standard secret bundle or Max secret bundle (FORMAT.md §5, §12).
pub fn keyfile(data: &[u8]) {
    let Some((&sel, b)) = data.split_first() else {
        return;
    };
    match sel % 4 {
        0 => {
            if let Ok(p) = PublicBundle::from_bytes(b) {
                assert_eq!(p.to_bytes(), b, "Standard public bundle is not canonical");
            }
        }
        1 => {
            if let Ok(p) = MaxPublic::from_bytes(b) {
                assert_eq!(p.to_bytes(), b, "Max public bundle is not canonical");
            }
        }
        2 => {
            let _ = SecretBundle::from_bytes(b);
        }
        _ => {
            let _ = MaxSecret::from_bytes(b);
        }
    }
}

/// In-memory public-key identities for [`decrypt`]: test data only
/// (`tests/fuzz/identity-*.bin`, written by `examples/make_fuzz_seeds.rs`).
pub struct FuzzIdentities {
    pub standard: SecretBundle,
    pub max: MaxSecret,
}

static IDENTITIES: OnceLock<FuzzIdentities> = OnceLock::new();

const STANDARD_IDENTITY: &[u8] = include_bytes!("../../../tests/fuzz/identity-standard.bin");
const MAX_IDENTITY: &[u8] = include_bytes!("../../../tests/fuzz/identity-max.bin");

pub fn identities() -> &'static FuzzIdentities {
    IDENTITIES.get_or_init(|| FuzzIdentities {
        standard: SecretBundle::from_bytes(STANDARD_IDENTITY)
            .expect("tests/fuzz Standard identity"),
        max: MaxSecret::from_bytes(MAX_IDENTITY).expect("tests/fuzz Max identity"),
    })
}

/// Writer that keeps only a running length, so a fuzz input cannot make the
/// target hold a large plaintext in memory.
struct Sink(u64);
impl Write for Sink {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0 += b.len() as u64;
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Outcome of one [`decrypt`] call, for corpus statistics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecryptOutcome {
    Refused,
    Decrypted,
}

/// The whole decrypt path of either profile (header, stanzas, KEMs, header MACs,
/// chunks, metadata, padding, file tag, signature block, trailing-data check)
/// against the in-memory public-key identities. The profile byte picks the
/// parser; a signed flag passes the identity's own public key as `--signer`.
/// Password stanzas are parsed and bounds-checked but never derived.
pub fn decrypt(data: &[u8]) -> DecryptOutcome {
    let ids = identities();
    let signed = data.len() > 11 && data[11] & format::FLAG_SIGNED != 0;
    let secret_key_file = data.len() > 11 && data[11] & format::FLAG_SECRET_KEY != 0;
    let mut sink = Sink(0);
    let ok = if data.len() > 10 && data[10] == Profile::Max.code() {
        let signer: Option<&MaxPublic> = signed.then_some(&ids.max.public);
        max::decrypt_stream(
            &mut &data[..],
            data.len() as u64,
            &MaxIdentity::Secret(&ids.max),
            signer,
            secret_key_file,
            &mut sink,
        )
        .is_ok()
    } else {
        let signer: Option<&PublicBundle> = signed.then_some(&ids.standard.public);
        payload::decrypt_stream(
            &mut &data[..],
            data.len() as u64,
            &Identity::Secret(&ids.standard),
            signer,
            secret_key_file,
            &mut sink,
        )
        .is_ok()
    };
    assert_eq!(
        password_kdf_calls(),
        0,
        "the decrypt target reached a password-key derivation (Argon2id or PBKDF2)"
    );
    if ok {
        DecryptOutcome::Decrypted
    } else {
        DecryptOutcome::Refused
    }
}
