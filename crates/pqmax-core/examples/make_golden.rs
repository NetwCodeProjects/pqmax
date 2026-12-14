//! Writes the Standard v1 golden files into tests/golden/standard (SPEC §9.5).
//! Run once; the outputs are committed and must keep decrypting byte-exactly.
//! Refuses to overwrite existing golden files.
//!
//!     cargo run --release -p pqmax-core --example make_golden
#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;

use pqmax_core::keys::{SecretBundle, fingerprint_hex};
use pqmax_core::payload::{self, EncryptRequest, Metadata, RecipientSpec};
use pqmax_core::{PBKDF2_MIN_ITERATIONS, Profile};

const RECIPIENT_PASS: &str = "pqmax golden recipient key 2026";
const SIGNER_PASS: &str = "pqmax golden signer key 2026";
const FILE_PASS: &str = "pqmax golden password stanza 2026";

fn main() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/golden/standard");
    fs::create_dir_all(&dir).unwrap();
    if dir.join("public-key.pqx").exists() {
        eprintln!(
            "golden files already exist in {}; refusing to overwrite",
            dir.display()
        );
        std::process::exit(1);
    }
    // 70,000 bytes: two chunks.
    let plain: Vec<u8> = (0..70_000u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect();
    fs::write(dir.join("plaintext.bin"), &plain).unwrap();
    let meta = Metadata {
        name: "plaintext.bin".into(),
        size: plain.len() as u64,
        mtime_secs: 1_765_670_400,
        mtime_nanos: 0,
    };

    let recipient = SecretBundle::generate(Profile::Standard, false).unwrap();
    let signer = SecretBundle::generate(Profile::Standard, true).unwrap();
    for (name, k, pass) in [
        ("recipient", &recipient, RECIPIENT_PASS),
        ("signer", &signer, SIGNER_PASS),
    ] {
        payload::write_secret_key_file(
            &dir.join(format!("{name}.key")),
            k,
            pass.as_bytes(),
            PBKDF2_MIN_ITERATIONS,
        )
        .unwrap();
        fs::write(dir.join(format!("{name}.pub")), k.public.to_bytes()).unwrap();
        fs::write(dir.join(format!("{name}.passphrase")), pass).unwrap();
    }
    fs::write(dir.join("password.passphrase"), FILE_PASS).unwrap();

    let write = |file: &str, req: EncryptRequest<'_>| {
        let mut out = Vec::new();
        payload::encrypt_stream(&req, &meta, &mut &plain[..], &mut out).unwrap();
        fs::write(dir.join(file), out).unwrap();
    };
    write(
        "public-key.pqx",
        EncryptRequest {
            recipients: vec![RecipientSpec::Public(&recipient.public)],
            signer: None,
            secret_key_file: false,
        },
    );
    write(
        "password.pqx",
        EncryptRequest {
            recipients: vec![RecipientSpec::Passphrase {
                passphrase: FILE_PASS.as_bytes(),
                iterations: PBKDF2_MIN_ITERATIONS,
            }],
            signer: None,
            secret_key_file: false,
        },
    );
    write(
        "signed.pqx",
        EncryptRequest {
            recipients: vec![RecipientSpec::Public(&recipient.public)],
            signer: Some(&signer),
            secret_key_file: false,
        },
    );

    let mut md = String::from(
        "# Standard v1 golden files\n\nTest data only (SPEC §9.5). The passphrases are test secrets kept inside tests/; never reuse them.\n\
         Generated once by `cargo run --release -p pqmax-core --example make_golden`; `standard_roundtrip.rs` decrypts every file byte-exactly.\n\n\
         | File | Bytes | SHA-256 | Contents |\n|---|---:|---|---|\n",
    );
    let what = [
        (
            "plaintext.bin",
            "expected plaintext (70,000 bytes, two chunks)",
        ),
        ("public-key.pqx", "encrypted to recipient.pub"),
        (
            "password.pqx",
            "encrypted to password.passphrase (PBKDF2 600,000)",
        ),
        (
            "signed.pqx",
            "encrypted to recipient.pub, signed by signer.key (needs --signer signer.pub)",
        ),
        ("recipient.pub", "recipient public bundle"),
        (
            "recipient.key",
            "recipient secret-key file (passphrase in recipient.passphrase)",
        ),
        ("recipient.passphrase", "test passphrase"),
        ("signer.pub", "signer public bundle (signing)"),
        (
            "signer.key",
            "signer secret-key file (passphrase in signer.passphrase)",
        ),
        ("signer.passphrase", "test passphrase"),
        ("password.passphrase", "test passphrase for password.pqx"),
    ];
    let mut rows = String::new();
    for (f, w) in what {
        let b = fs::read(dir.join(f)).unwrap();
        let h = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &b);
        rows.push_str(&format!(
            "| `{f}` | {} | `{}` | {w} |\n",
            b.len(),
            pqmax_core::hex(h.as_ref())
        ));
    }
    md.push_str(&rows);
    md.push_str(&format!(
        "\nFingerprints (SHA3-512 of the public bundle):\n\n- recipient.pub `{}`\n- signer.pub `{}`\n",
        fingerprint_hex(&recipient.public.fingerprint()),
        fingerprint_hex(&signer.public.fingerprint())
    ));
    fs::write(dir.join("MANIFEST.md"), md).unwrap();
    println!("golden files written to {}", dir.display());
}
