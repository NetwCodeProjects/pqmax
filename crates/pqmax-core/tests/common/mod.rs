//! Shared helpers for the pqmax-core integration tests. Test secrets stay here.
#![allow(dead_code)]

use std::path::{Path, PathBuf};

use pqmax_core::keys::SecretBundle;
use pqmax_core::payload::{self, EncryptRequest, Identity, Metadata, RecipientSpec};
use pqmax_core::{Error, PBKDF2_MIN_ITERATIONS, Profile};

pub const PASS_A: &[u8] = b"pqmax test passphrase alpha 0001";
pub const PASS_B: &[u8] = b"pqmax test passphrase bravo 0002";

/// A fresh, empty folder under Cargo's test tmp dir (on E:, never C:).
pub fn scratch(name: &str) -> PathBuf {
    let mut r = [0u8; 6];
    pqmax_core::random_fill(&mut r).unwrap();
    let d = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{}", pqmax_core::hex(&r)));
    std::fs::create_dir_all(&d).unwrap();
    d
}

pub fn entries(dir: &Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect()
}

pub fn key(sign: bool) -> SecretBundle {
    SecretBundle::generate(Profile::Standard, sign).unwrap()
}

pub fn meta(name: &str, size: usize) -> Metadata {
    Metadata {
        name: name.into(),
        size: size as u64,
        mtime_secs: 1_765_000_000,
        mtime_nanos: 123,
    }
}

/// Deterministic test content.
pub fn content(n: usize, seed: u8) -> Vec<u8> {
    (0..n)
        .map(|i| (i as u32).wrapping_mul(2_654_435_761).to_be_bytes()[0] ^ seed)
        .collect()
}

pub fn encrypt_mem(req: &EncryptRequest<'_>, m: &Metadata, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    payload::encrypt_stream(req, m, &mut &data[..], &mut out).unwrap();
    out
}

pub fn decrypt_mem(
    file: &[u8],
    id: &Identity<'_>,
    signer: Option<&pqmax_core::keys::PublicBundle>,
) -> Result<(Metadata, Vec<u8>), Error> {
    let mut out = Vec::new();
    let d = payload::decrypt_stream(
        &mut &file[..],
        file.len() as u64,
        id,
        signer,
        false,
        &mut out,
    )?;
    Ok((d.meta, out))
}

pub fn pub_req<'a>(to: &'a SecretBundle) -> EncryptRequest<'a> {
    EncryptRequest {
        recipients: vec![RecipientSpec::Public(&to.public)],
        signer: None,
        secret_key_file: false,
    }
}

pub fn pass_req(p: &[u8]) -> EncryptRequest<'_> {
    EncryptRequest {
        recipients: vec![RecipientSpec::Passphrase {
            passphrase: p,
            iterations: PBKDF2_MIN_ITERATIONS,
        }],
        signer: None,
        secret_key_file: false,
    }
}
