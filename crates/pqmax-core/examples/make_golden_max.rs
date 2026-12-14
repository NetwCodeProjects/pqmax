//! Writes the Max v1 golden files into tests/golden/max (SPEC §9.5).
//! Run once; the outputs are committed and must keep decrypting byte-exactly.
//! Refuses to overwrite existing golden files. Test data only.
//!
//!     cargo run --release -p pqmax-core --example make_golden_max
#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;

use aws_lc_rs::digest;
use pqmax_core::keys::fingerprint_hex;
use pqmax_core::max::{
    self, MaxEncryptRequest, MaxRecipient, MaxSecret, PasswordFactors, PasswordParams,
};
use pqmax_core::payload::Metadata;
use pqmax_core::{Profile, wordlist};

/// Typed passphrase of the recipient key (with its key file), test data only.
const RECIPIENT_PASS: &str = "pqmax golden max recipient key 2026";
const RECIPIENT_KEYFILE: &[u8] = b"pqmax golden max recipient key file 2026: test data only";
const FILE_PASS: &str = "pqmax golden max password stanza 2026";
const FILE_KEYFILE: &[u8] = b"pqmax golden max password key file 2026: test data only";

fn main() {
    // liboqs McEliece-8192128 key generation needs more than the 1 MiB main-thread stack.
    std::thread::Builder::new()
        .stack_size(64 << 20)
        .spawn(run)
        .unwrap()
        .join()
        .unwrap();
}

fn run() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/golden/max");
    fs::create_dir_all(&dir).unwrap();
    if dir.join("public-key.pqx").exists() {
        eprintln!(
            "golden files already exist in {}; refusing to overwrite",
            dir.display()
        );
        std::process::exit(1);
    }
    // 70,000 bytes, the Standard golden plaintext's generator: two chunks.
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

    // One signing key pair: recipient of public-key.pqx and signed.pqx, and the signer.
    let recipient = MaxSecret::generate(true).unwrap();
    let floor = PasswordParams::FLOOR;
    max::write_secret_key_file(
        &dir.join("recipient.key"),
        &recipient,
        PasswordFactors {
            passphrase: RECIPIENT_PASS.as_bytes(),
            keyfile: Some(RECIPIENT_KEYFILE),
            yubikey: None,
        },
        floor,
    )
    .unwrap();
    fs::write(dir.join("recipient.pub"), recipient.public.to_bytes()).unwrap();
    fs::write(dir.join("recipient.passphrase"), RECIPIENT_PASS).unwrap();
    fs::write(dir.join("recipient.keyfile"), RECIPIENT_KEYFILE).unwrap();
    fs::write(dir.join("password-keyfile.passphrase"), FILE_PASS).unwrap();
    fs::write(dir.join("password-keyfile.keyfile"), FILE_KEYFILE).unwrap();
    let generated = wordlist::generate(Profile::Max, wordlist::MAX_WORDS).unwrap();
    fs::write(
        dir.join("password-generated.passphrase"),
        generated.as_bytes(),
    )
    .unwrap();

    let write = |file: &str, req: MaxEncryptRequest<'_>| {
        let mut out = Vec::new();
        max::encrypt_stream(&req, &meta, &mut &plain[..], &mut out).unwrap();
        fs::write(dir.join(file), out).unwrap();
    };
    write(
        "public-key.pqx",
        MaxEncryptRequest {
            recipients: vec![MaxRecipient::Public(&recipient.public)],
            signer: None,
            secret_key_file: false,
        },
    );
    write(
        "password-keyfile.pqx",
        MaxEncryptRequest {
            recipients: vec![MaxRecipient::Password {
                factors: PasswordFactors {
                    passphrase: FILE_PASS.as_bytes(),
                    keyfile: Some(FILE_KEYFILE),
                    yubikey: None,
                },
                params: floor,
            }],
            signer: None,
            secret_key_file: false,
        },
    );
    write(
        "password-generated.pqx",
        MaxEncryptRequest {
            recipients: vec![MaxRecipient::Password {
                factors: PasswordFactors {
                    passphrase: generated.as_bytes(),
                    keyfile: None,
                    yubikey: None,
                },
                params: floor,
            }],
            signer: None,
            secret_key_file: false,
        },
    );
    write(
        "signed.pqx",
        MaxEncryptRequest {
            recipients: vec![MaxRecipient::Public(&recipient.public)],
            signer: Some(&recipient),
            secret_key_file: false,
        },
    );

    let mut md = String::from(
        "# Max v1 golden files\n\n\
Test data only (SPEC §9.5). The passphrases and key files are test secrets kept inside tests/; never reuse them.\n\
Generated once by `cargo run --release -p pqmax-core --example make_golden_max` (M3-close, after the owner accepted HQC as an uncredited extra layer, msg 274). \
`max_roundtrip.rs::golden_max_files_decrypt_byte_exactly` decrypts every file byte-exactly and `golden_max_layout_matches_format_md` checks the layout against FORMAT.md §13–§15.\n\n\
| File | Bytes | SHA-256 | Contents |\n|---|---:|---|---|\n",
    );
    let rows: [(&str, &str); 13] = [
        (
            "plaintext.bin",
            "expected plaintext (70,000 bytes, two chunks)",
        ),
        (
            "public-key.pqx",
            "encrypted to recipient.pub (ML-KEM-1024 + FrodoKEM-1344-SHAKE + Classic McEliece-8192128 + HQC-256 + ECDH P-521)",
        ),
        (
            "password-keyfile.pqx",
            "encrypted to password-keyfile.passphrase + password-keyfile.keyfile (Argon2id 2 GiB, t=4, p=4 -> PBKDF2-HMAC-SHA-512 600,000 -> key file)",
        ),
        (
            "password-generated.pqx",
            "encrypted to the generated 10-word passphrase in password-generated.passphrase alone (no key file; factors 0x00)",
        ),
        (
            "signed.pqx",
            "encrypted to recipient.pub and signed by the same key pair (ML-DSA-87 + SLH-DSA-SHAKE-256s + ECDSA P-521; needs --signer recipient.pub)",
        ),
        ("recipient.pub", "recipient public bundle with signing keys"),
        (
            "recipient.key",
            "recipient secret-key file (passphrase recipient.passphrase + key file recipient.keyfile)",
        ),
        ("recipient.passphrase", "test passphrase"),
        ("recipient.keyfile", "test key file"),
        (
            "password-keyfile.passphrase",
            "test passphrase for password-keyfile.pqx",
        ),
        (
            "password-keyfile.keyfile",
            "test key file for password-keyfile.pqx",
        ),
        (
            "password-generated.passphrase",
            "generated test passphrase (10 EFF words) for password-generated.pqx",
        ),
        ("MANIFEST.md", "this file (not hashed)"),
    ];
    for (f, what) in rows.iter().take(12) {
        let b = fs::read(dir.join(f)).unwrap();
        let h = pqmax_core::hex(digest::digest(&digest::SHA256, &b).as_ref());
        md.push_str(&format!("| `{f}` | {} | `{h}` | {what} |\n", b.len()));
    }
    md.push_str(&format!(
        "\nFingerprint (SHA3-512 of the public bundle):\n\n- recipient.pub `{}`\n",
        fingerprint_hex(&recipient.public.fingerprint())
    ));
    fs::write(dir.join("MANIFEST.md"), md).unwrap();
    println!("wrote {}", dir.display());
}
