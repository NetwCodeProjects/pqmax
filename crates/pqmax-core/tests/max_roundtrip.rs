//! Max profile round trips (SPEC §5, §6; FORMAT.md §12–§16).
//!
//! Every Argon2id derivation here uses the real floor (2 GiB, 4 passes, 4
//! lanes) and runs one at a time: the evidence run uses `--test-threads=1` at
//! below-normal priority, and no test here derives in more than one thread.
//!
//! HQC is an uncredited extra layer (owner decision, msg 274). The Max golden
//! files (tests/golden/max) are decrypted byte-exactly at the end of this file.
//!
//! Password-only Max (a generated passphrase, no key file) is round-tripped in
//! `passphrase.rs`; typed passphrases without a key file are refused there and
//! in `cli_max_refusals` (SPEC §3, A17).
//!
//! Output lines start with `MAX`.
#![forbid(unsafe_code)]

use std::fs;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use pqmax_core::max::{
    self, MaxEncryptRequest, MaxIdentity, MaxPublic, MaxRecipient, MaxSecret, PasswordFactors,
    PasswordParams, YubiKeyTestDouble, padme,
};
use pqmax_core::payload::{Destination, Metadata};
use pqmax_core::{CHUNK_SIZE, Error};

// Test secrets (tests only).
const PASS_A: &[u8] = b"pqmax max test passphrase alpha 01";
const PASS_B: &[u8] = b"pqmax max test passphrase bravo 02";
const KEYFILE_A: &[u8] = b"pqmax max test key file A: any bytes will do, kept secret";
const YUBI_SECRET: &[u8] = b"pqmax test double HMAC secret 20";

fn scratch(name: &str) -> PathBuf {
    let mut r = [0u8; 6];
    pqmax_core::random_fill(&mut r).unwrap();
    let d =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("max-{name}-{}", pqmax_core::hex(&r)));
    fs::create_dir_all(&d).unwrap();
    d
}

fn meta(name: &str, size: usize) -> Metadata {
    Metadata {
        name: name.into(),
        size: size as u64,
        mtime_secs: 1_765_000_000,
        mtime_nanos: 7,
    }
}

fn content(n: usize, seed: u8) -> Vec<u8> {
    (0..n)
        .map(|i| (i as u32).wrapping_mul(2_654_435_761).to_be_bytes()[0] ^ seed)
        .collect()
}

fn enc(req: &MaxEncryptRequest<'_>, m: &Metadata, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    max::encrypt_stream(req, m, &mut &data[..], &mut out).unwrap();
    out
}

/// (metadata, content, signer fingerprint)
type Opened = (Metadata, Vec<u8>, Option<[u8; 64]>);

fn dec(file: &[u8], id: &MaxIdentity<'_>, signer: Option<&MaxPublic>) -> Result<Opened, Error> {
    let mut out = Vec::new();
    let d = max::decrypt_stream(
        &mut &file[..],
        file.len() as u64,
        id,
        signer,
        false,
        &mut out,
    )?;
    Ok((d.meta, out, d.signer_fingerprint))
}

fn pw<'a>(
    p: &'a [u8],
    kf: Option<&'a [u8]>,
    y: Option<&'a YubiKeyTestDouble>,
) -> PasswordFactors<'a> {
    PasswordFactors {
        passphrase: p,
        keyfile: kf,
        yubikey: y.map(|y| y as &dyn max::ChallengeResponse),
    }
}

fn peak_working_set_mib() -> Option<f64> {
    let pid = std::process::id();
    let o = Command::new("powershell")
        .args([
            "-NoProfile",
            "-Command",
            &format!("(Get-Process -Id {pid}).PeakWorkingSet64"),
        ])
        .output()
        .ok()?;
    String::from_utf8_lossy(&o.stdout)
        .trim()
        .parse::<f64>()
        .ok()
        .map(|b| b / 1_048_576.0)
}

#[test]
fn padme_lengths() {
    // Hand-computed from the Padmé definition (FORMAT.md §15.3).
    for (l, want) in [
        (0u64, 0u64),
        (1, 1),
        (2, 2),
        (3, 3),
        (9, 10),
        (100, 104),
        (1000, 1024),
        (65_536, 65_536),
        (65_537, 67_584),
        (1 << 30, 1 << 30),
        ((1 << 30) + 1, (1 << 30) + (1 << 25)),
    ] {
        assert_eq!(padme(l), want, "padme({l})");
    }
    let mut worst = 0f64;
    for l in (2..2_000_000u64).step_by(997) {
        let p = padme(l);
        assert!(p >= l);
        worst = worst.max((p - l) as f64 / l as f64);
    }
    assert!(worst <= 0.12, "Padmé overhead {worst}");
    println!(
        "MAX | Padmé | 11 hand-computed lengths; worst overhead {:.2} % over 2,006 lengths up to 2 MB (measured) | ok",
        worst * 100.0
    );
}

#[test]
fn key_bundles_fingerprint_and_secret_file_layout() {
    let k = MaxSecret::generate(true).unwrap();
    let pb = k.public.to_bytes();
    assert_eq!(pb.len(), max::PUB_LEN_MAX_SIGNING);
    assert_eq!(MaxPublic::from_bytes(&pb).unwrap(), k.public);
    let sb = k.to_bytes();
    let back = MaxSecret::from_bytes(&sb).unwrap();
    assert_eq!(back.public, k.public);
    // Fingerprint = SHA3-512 of the canonical bundle.
    let fp = k.public.fingerprint();
    assert_eq!(fp.len(), 64);
    // A secret bundle whose HQC secret belongs to another key is refused on load.
    let other = MaxSecret::generate(false).unwrap();
    let mut mixed = k.to_bytes().to_vec();
    let at = 14
        + pb.len()
        + pqmax_core::format::MLKEM1024_DK_LEN
        + pqmax_core::pqc::FRODO_SK_LEN
        + pqmax_core::pqc::MCE_SK_LEN;
    mixed[at..at + pqmax_core::pqc::HQC_SK_LEN].copy_from_slice(&other.hqc_sk);
    assert!(
        MaxSecret::from_bytes(&mixed).is_err(),
        "mismatched HQC secret accepted"
    );
    let unsigned = other.public.to_bytes();
    assert_eq!(unsigned.len(), max::PUB_LEN_MAX);
    println!(
        "MAX | key bundles | public {} bytes (signing {}), secret {} bytes (signing); fingerprint SHA3-512; mismatched HQC secret refused on load | ok",
        unsigned.len(),
        pb.len(),
        sb.len()
    );
}

#[test]
fn sizes_to_a_public_key() {
    let k = MaxSecret::generate(false).unwrap();
    for size in [0usize, 1, 65_535, 65_536, 65_537, 3 * 65_536] {
        let data = content(size, size as u8);
        let m = meta("data.bin", size);
        let req = MaxEncryptRequest {
            recipients: vec![MaxRecipient::Public(&k.public)],
            signer: None,
            secret_key_file: false,
        };
        let file = enc(&req, &m, &data);
        let (m2, out, _) = dec(&file, &MaxIdentity::Secret(&k), None).unwrap();
        assert_eq!(out, data, "size {size}");
        assert_eq!(m2, m);
        let h = max::parse_header(&mut &file[..]).unwrap();
        let (n, last) = max::layout(h.raw.len() as u64, file.len() as u64, false).unwrap();
        let stream = (n - 1) * CHUNK_SIZE as u64 + (last - 16) as u64;
        assert_eq!(
            stream,
            padme(m.encode().len() as u64 + size as u64),
            "size {size}: padded stream length"
        );
        println!(
            "MAX | size {size} | public key | header {} bytes, {n} chunk(s), padded stream {stream} bytes, file {} bytes | round trip ok",
            h.raw.len(),
            file.len()
        );
    }
}

#[test]
fn multiple_recipients_each_open() {
    let k1 = MaxSecret::generate(false).unwrap();
    let k2 = MaxSecret::generate(false).unwrap();
    let k3 = MaxSecret::generate(false).unwrap();
    let data = content(70_000, 3);
    let m = meta("multi.bin", data.len());
    let req = MaxEncryptRequest {
        recipients: vec![
            MaxRecipient::Public(&k1.public),
            MaxRecipient::Public(&k2.public),
            MaxRecipient::Public(&k3.public),
            MaxRecipient::Password {
                factors: pw(PASS_A, Some(KEYFILE_A), None),
                params: PasswordParams::FLOOR,
            },
        ],
        signer: None,
        secret_key_file: false,
    };
    let file = enc(&req, &m, &data);
    for (i, k) in [&k1, &k2, &k3].iter().enumerate() {
        assert_eq!(
            dec(&file, &MaxIdentity::Secret(k), None).unwrap().1,
            data,
            "recipient {i}"
        );
    }
    let t0 = Instant::now();
    assert_eq!(
        dec(
            &file,
            &MaxIdentity::Password(pw(PASS_A, Some(KEYFILE_A), None)),
            None
        )
        .unwrap()
        .1,
        data
    );
    println!(
        "MAX | 3 public keys + passphrase with key file | each of the 4 recipients opens the file; password open {:.1} s (measured) | ok",
        t0.elapsed().as_secs_f64()
    );
}

#[test]
fn password_with_key_file() {
    let data = content(100_000, 4);
    let m = meta("pk.bin", data.len());
    let req = MaxEncryptRequest {
        recipients: vec![MaxRecipient::Password {
            factors: pw(PASS_A, Some(KEYFILE_A), None),
            params: PasswordParams::FLOOR,
        }],
        signer: None,
        secret_key_file: false,
    };
    let t0 = Instant::now();
    let file = enc(&req, &m, &data);
    let te = t0.elapsed();
    let h = max::parse_header(&mut &file[..]).unwrap();
    match &h.stanzas[0] {
        max::MaxStanza::Password {
            params, factors, ..
        } => {
            assert_eq!(*params, PasswordParams::FLOOR);
            assert_eq!(
                *factors,
                max::FACTOR_KEYFILE,
                "stanza records the factors used"
            );
        }
        _ => panic!("expected a password stanza"),
    }
    // The stanza stores which factors were used, never their values.
    assert!(!file.windows(KEYFILE_A.len()).any(|w| w == KEYFILE_A));
    assert!(!file.windows(PASS_A.len()).any(|w| w == PASS_A));
    let t0 = Instant::now();
    assert_eq!(
        dec(
            &file,
            &MaxIdentity::Password(pw(PASS_A, Some(KEYFILE_A), None)),
            None
        )
        .unwrap()
        .1,
        data
    );
    println!(
        "MAX | passphrase + key file | Argon2id 2,097,152 KiB t=4 p=4 -> PBKDF2-HMAC-SHA-512 600,000 -> HMAC-SHA-512 key file | encrypt {:.1} s, decrypt {:.1} s (measured) | round trip ok",
        te.as_secs_f64(),
        t0.elapsed().as_secs_f64()
    );
}

#[test]
fn password_with_key_file_and_yubikey_test_double() {
    let y = YubiKeyTestDouble {
        secret: YUBI_SECRET.to_vec(),
    };
    let data = content(5000, 5);
    let m = meta("pky.bin", data.len());
    let req = MaxEncryptRequest {
        recipients: vec![MaxRecipient::Password {
            factors: pw(PASS_A, Some(KEYFILE_A), Some(&y)),
            params: PasswordParams::FLOOR,
        }],
        signer: None,
        secret_key_file: false,
    };
    let file = enc(&req, &m, &data);
    match &max::parse_header(&mut &file[..]).unwrap().stanzas[0] {
        max::MaxStanza::Password { factors, .. } => {
            assert_eq!(*factors, max::FACTOR_KEYFILE | max::FACTOR_YUBIKEY)
        }
        _ => panic!(),
    }
    assert_eq!(
        dec(
            &file,
            &MaxIdentity::Password(pw(PASS_A, Some(KEYFILE_A), Some(&y))),
            None
        )
        .unwrap()
        .1,
        data
    );
    println!(
        "MAX | passphrase + key file + YubiKey (test double, untested on hardware) | factors byte 0x03 | round trip ok"
    );
}

#[test]
fn signed_file_and_secret_key_file() {
    let r = MaxSecret::generate(false).unwrap();
    let s = MaxSecret::generate(true).unwrap();
    let dir = scratch("sk");
    let kp = dir.join("signer.key");
    let t0 = Instant::now();
    max::write_secret_key_file(
        &kp,
        &s,
        pw(PASS_B, Some(KEYFILE_A), None),
        PasswordParams::FLOOR,
    )
    .unwrap();
    let tw = t0.elapsed();
    let t0 = Instant::now();
    let s2 = max::read_secret_key_file(&kp, pw(PASS_B, Some(KEYFILE_A), None)).unwrap();
    let tr = t0.elapsed();
    assert_eq!(s2.public, s.public);
    assert!(matches!(
        max::read_secret_key_file(&kp, pw(PASS_A, Some(KEYFILE_A), None)),
        Err(Error::NoKey)
    ));
    let data = content(3 * 65_536 + 5, 6);
    let m = meta("signed.bin", data.len());
    let req = MaxEncryptRequest {
        recipients: vec![MaxRecipient::Public(&r.public)],
        signer: Some(&s2),
        secret_key_file: false,
    };
    let file = enc(&req, &m, &data);
    let (_, out, fp) = dec(&file, &MaxIdentity::Secret(&r), Some(&s.public)).unwrap();
    assert_eq!(out, data);
    assert_eq!(fp, Some(s.public.fingerprint()));
    assert!(
        matches!(
            dec(&file, &MaxIdentity::Secret(&r), None),
            Err(Error::Signature(_))
        ),
        "signed file needs --signer"
    );
    println!(
        "MAX | signed (ML-DSA-87 + SLH-DSA-SHAKE-256s + ECDSA P-521) | signer key from a secret-key file (passphrase + key file; write {:.1} s, read {:.1} s, measured); wrong passphrase refused | round trip ok, all three signatures verified",
        tw.as_secs_f64(),
        tr.as_secs_f64()
    );
}

/// Key detection (docs/plans/key-detection.md): Max with several candidate signers.
#[test]
fn signed_file_with_several_candidate_signers() {
    let r = MaxSecret::generate(false).unwrap();
    let s = MaxSecret::generate(true).unwrap();
    let other = MaxSecret::generate(true).unwrap();
    let data = content(100_000, 4);
    let req = MaxEncryptRequest {
        recipients: vec![MaxRecipient::Public(&r.public)],
        signer: Some(&s),
        secret_key_file: false,
    };
    let file = enc(&req, &meta("signed.bin", data.len()), &data);
    let open = |cands: &[&MaxPublic]| {
        let mut out = Vec::new();
        max::decrypt_stream_signers(
            &mut &file[..],
            file.len() as u64,
            &MaxIdentity::Secret(&r),
            cands,
            false,
            &mut out,
        )
        .map(|d| (out, d.signer_fingerprint))
    };
    let (out, fp) = open(&[&other.public, &s.public]).unwrap();
    assert_eq!(out, data);
    assert_eq!(fp, Some(s.public.fingerprint()));
    match open(&[&other.public]) {
        Err(Error::Signature(m)) => assert!(m.contains("not by the supplied signer key"), "{m}"),
        r => panic!("expected a signature refusal, got {:?}", r.map(|x| x.1)),
    }
    println!(
        "MAX | signed, several candidate signers | matching one used; a non-matching one refused | ok"
    );
}

/// Argon2id at the 2 GiB floor, alone, with the process ID and peak working set.
#[test]
fn argon2id_floor_derivation_alone() {
    let salt = [7u8; 32];
    let f = pw(PASS_A, Some(KEYFILE_A), None);
    let t0 = Instant::now();
    let k = max::password_key(&f, &salt, &PasswordParams::FLOOR, max::FACTOR_KEYFILE).unwrap();
    let el = t0.elapsed();
    assert_eq!(k.len(), 64);
    let ws = peak_working_set_mib();
    println!(
        "MAX | Argon2id floor (2,097,152 KiB, t=4, p=4) + PBKDF2-HMAC-SHA-512 600,000 + key file + HKDF-SHA-512 XOR KMAC256 | one derivation {:.2} s (measured) | test process PID {} | peak working set {} (measured, whole process)",
        el.as_secs_f64(),
        std::process::id(),
        ws.map(|m| format!("{m:.0} MiB"))
            .unwrap_or_else(|| "not available".into())
    );
}

/// 1 GiB through the file path (streaming; below-normal priority in the evidence run).
#[test]
fn one_gib_file_round_trip() {
    const N: u64 = 1 << 30;
    let k = MaxSecret::generate(false).unwrap();
    let dir = scratch("1gib");
    let input = dir.join("big.bin");
    {
        let mut w = BufWriter::with_capacity(1 << 20, fs::File::create(&input).unwrap());
        let block = content(1 << 20, 9);
        for i in 0..(N >> 20) {
            let mut b = block.clone();
            b[..8].copy_from_slice(&i.to_be_bytes());
            w.write_all(&b).unwrap();
        }
        w.flush().unwrap();
    }
    let enc_path = dir.join("big.pqx");
    let req = MaxEncryptRequest {
        recipients: vec![MaxRecipient::Public(&k.public)],
        signer: None,
        secret_key_file: false,
    };
    let t0 = Instant::now();
    max::encrypt_file(&input, &enc_path, &req).unwrap();
    let te = t0.elapsed();
    let out = dir.join("out");
    fs::create_dir(&out).unwrap();
    let t0 = Instant::now();
    let (path, d) = max::decrypt_file(
        &enc_path,
        &Destination::Dir(out.clone()),
        &MaxIdentity::Secret(&k),
        None,
    )
    .unwrap();
    let td = t0.elapsed();
    assert_eq!(d.meta.size, N);
    // Compare in 1 MiB blocks.
    let mut a = BufReader::with_capacity(1 << 20, fs::File::open(&input).unwrap());
    let mut b = BufReader::with_capacity(1 << 20, fs::File::open(&path).unwrap());
    let (mut x, mut y) = (vec![0u8; 1 << 20], vec![0u8; 1 << 20]);
    for _ in 0..(N >> 20) {
        a.read_exact(&mut x).unwrap();
        b.read_exact(&mut y).unwrap();
        assert!(x == y, "1 GiB content differs");
    }
    let ct = fs::metadata(&enc_path).unwrap().len();
    for p in [&input, &enc_path, &path] {
        fs::remove_file(p).unwrap();
    }
    println!(
        "MAX | 1 GiB (1,073,741,824 bytes) | file {ct} bytes | encrypt {:.1} s ({:.0} MiB/s), decrypt {:.1} s ({:.0} MiB/s) (measured, below-normal priority, XChaCha20 -> Serpent-256-CTR -> AES-256-GCM) | round trip ok",
        te.as_secs_f64(),
        1024.0 / te.as_secs_f64(),
        td.as_secs_f64(),
        1024.0 / td.as_secs_f64()
    );
}

/// RNG: OS generator + AWS-LC generator, mixed through SHA-512 (FORMAT.md §16.4).
#[test]
fn rng_mixes_two_sources() {
    let a = [0x11u8; 64];
    let o = [0x22u8; 64];
    let base = max::mix_rng_block(0, &a, &o);
    // Each source alone changes the output: neither is ignored.
    let mut a2 = a;
    a2[63] ^= 1;
    let mut o2 = o;
    o2[0] ^= 1;
    assert_ne!(
        max::mix_rng_block(0, &a2, &o),
        base,
        "AWS-LC source ignored"
    );
    assert_ne!(max::mix_rng_block(0, &a, &o2), base, "OS source ignored");
    assert_ne!(max::mix_rng_block(1, &a, &o), base, "counter ignored");
    // Known answer: SHA-512("pqmax v1 rng" || be32(0) || a || o), computed independently here.
    let mut x = b"pqmax v1 rng".to_vec();
    x.extend(0u32.to_be_bytes());
    x.extend(a);
    x.extend(o);
    assert_eq!(
        &base[..],
        aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA512, &x).as_ref()
    );
    // Live output: distinct blocks, no all-zero block.
    let mut buf = vec![0u8; 64 * 64];
    max::random_fill(&mut buf).unwrap();
    let mut blocks: Vec<&[u8]> = buf.chunks(64).collect();
    assert!(blocks.iter().all(|b| b.iter().any(|&c| c != 0)));
    blocks.sort();
    blocks.dedup();
    assert_eq!(blocks.len(), 64);
    println!(
        "MAX | RNG | output depends on both sources and the counter; layout matches SHA-512(label || counter || AWS-LC || OS); 64 live blocks distinct | ok"
    );
}

#[test]
fn serpent_key_size_guard() {
    assert!(
        max::serpent_keyiv_path_refuses_32_byte_key(),
        "KeyIvInit path accepted a 32-byte key"
    );
    println!(
        "MAX | Serpent-256 | the KeyIvInit path refuses a 32-byte key, so the shipped path (new_from_slice + InnerIvInit) is the only one in use | ok"
    );
}

// ---------------------------------------------------------------------------
// CLI (pqmax.exe): Max keygen / encrypt / decrypt / inspect / fingerprint and refusals.

fn pqmax_exe() -> PathBuf {
    let profile = if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    };
    Path::new(env!("CARGO_TARGET_TMPDIR"))
        .parent()
        .unwrap()
        .join(profile)
        .join("pqmax.exe")
}

fn run(dir: &Path, args: &[&str]) -> (i32, String, String) {
    let o = Command::new(pqmax_exe())
        .args(args)
        .current_dir(dir)
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    (
        o.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

#[test]
fn cli_max_round_trip() {
    let dir = scratch("cli");
    fs::write(dir.join("pass.txt"), PASS_A).unwrap();
    fs::write(dir.join("kf.bin"), KEYFILE_A).unwrap();
    let data = content(200_000, 10);
    fs::write(dir.join("in.bin"), &data).unwrap();
    let (c, out, err) = run(
        &dir,
        &[
            "keygen",
            "--profile",
            "max",
            "--sign",
            "-o",
            "me",
            "--passphrase-file",
            "pass.txt",
            "--keyfile",
            "kf.bin",
        ],
    );
    assert_eq!(c, 0, "keygen: {out}{err}");
    assert!(out.contains("max, signing"), "{out}");
    let (c, fp_out, _) = run(&dir, &["fingerprint", "me.pub"]);
    assert_eq!(c, 0);
    assert!(fp_out.contains("max, signing"));
    let (c, out, err) = run(
        &dir,
        &[
            "encrypt",
            "-r",
            "me.pub",
            "--sign",
            "me.key",
            "--sign-passphrase-file",
            "pass.txt",
            "--sign-keyfile",
            "kf.bin",
            "in.bin",
            "-o",
            "in.pqx",
        ],
    );
    assert_eq!(c, 0, "encrypt: {out}{err}");
    let (c, out, _) = run(&dir, &["inspect", "in.pqx"]);
    assert_eq!(c, 0);
    // The CLI wraps values to 60 columns with a 12-space hanging indent; undo it.
    let out = out.replace("\n            ", " ");
    assert!(
        out.contains("max")
            && out.contains("HQC-256")
            && out.contains("yes (ML-DSA-87 + SLH-DSA-SHAKE-256s + ECDSA P-521"),
        "{out}"
    );
    fs::create_dir(dir.join("out")).unwrap();
    let (c, out, err) = run(
        &dir,
        &[
            "decrypt",
            "-i",
            "me.key",
            "--keyfile",
            "kf.bin",
            "--passphrase-file",
            "pass.txt",
            "--signer",
            "me.pub",
            "in.pqx",
            "-o",
            "out",
        ],
    );
    assert_eq!(c, 0, "decrypt: {out}{err}");
    let out = out.replace("\n            ", " ");
    assert!(
        out.contains("verified (ML-DSA-87 + SLH-DSA-SHAKE-256s + ECDSA P-521)"),
        "{out}"
    );
    assert_eq!(fs::read(dir.join("out").join("in.bin")).unwrap(), data);
    println!(
        "MAX | CLI | keygen --profile max --sign (passphrase + key file), fingerprint, encrypt -r --sign, inspect, decrypt -i --signer | exit 0 each, content identical | ok"
    );
}

#[test]
fn cli_max_refusals() {
    let dir = scratch("cli-refuse");
    fs::write(dir.join("pass.txt"), PASS_A).unwrap();
    fs::write(dir.join("short.txt"), b"too short 123").unwrap();
    fs::write(dir.join("kf.bin"), KEYFILE_A).unwrap();
    fs::write(dir.join("in.bin"), b"hello").unwrap();
    // A Standard key pair for the mixing cases (Standard keygen is fast).
    fs::write(dir.join("stdpass.txt"), b"pqmax test passphrase alpha 0001").unwrap();
    let (c, _, e) = run(
        &dir,
        &[
            "keygen",
            "--profile",
            "standard",
            "-o",
            "std",
            "--passphrase-file",
            "stdpass.txt",
        ],
    );
    assert_eq!(c, 0, "{e}");
    let mk = MaxSecret::generate(false).unwrap();
    fs::write(dir.join("max.pub"), mk.public.to_bytes()).unwrap();

    let cases: Vec<(&str, Vec<&str>, i32, &str)> = vec![
        (
            "Max keygen, typed passphrase without --keyfile (A17)",
            vec![
                "keygen",
                "--profile",
                "max",
                "-o",
                "a",
                "--passphrase-file",
                "pass.txt",
            ],
            4,
            "only together with --keyfile",
        ),
        (
            "Max encrypt --password, typed passphrase without --keyfile (A17)",
            vec![
                "encrypt",
                "--profile",
                "max",
                "--password",
                "--passphrase-file",
                "pass.txt",
                "in.bin",
                "-o",
                "x.pqx",
            ],
            4,
            "only together with --keyfile",
        ),
        (
            "Max keygen --yubikey",
            vec![
                "keygen",
                "--profile",
                "max",
                "-o",
                "b",
                "--passphrase-file",
                "pass.txt",
                "--keyfile",
                "kf.bin",
                "--yubikey",
            ],
            4,
            "untested on hardware",
        ),
        (
            "Max encrypt --yubikey",
            vec![
                "encrypt",
                "-r",
                "max.pub",
                "--yubikey",
                "in.bin",
                "-o",
                "y.pqx",
            ],
            4,
            "untested on hardware",
        ),
        (
            "Max passphrase under 20 characters",
            vec![
                "keygen",
                "--profile",
                "max",
                "-o",
                "c",
                "--passphrase-file",
                "short.txt",
                "--keyfile",
                "kf.bin",
            ],
            10,
            "at least 20",
        ),
        (
            "profile mixing: Standard and Max recipients",
            vec![
                "encrypt", "-r", "std.pub", "-r", "max.pub", "in.bin", "-o", "z.pqx",
            ],
            4,
            "profile mixing",
        ),
        (
            "profile mixing: --profile standard with a Max key",
            vec![
                "encrypt",
                "--profile",
                "standard",
                "-r",
                "max.pub",
                "in.bin",
                "-o",
                "z.pqx",
            ],
            4,
            "profile mixing",
        ),
        (
            "profile mixing: Max file signed with a Standard key",
            vec![
                "encrypt", "-r", "max.pub", "--sign", "std.key", "in.bin", "-o", "z.pqx",
            ],
            4,
            "profile mixing",
        ),
    ];
    for (what, args, want, text) in &cases {
        let before = {
            let mut e: Vec<_> = fs::read_dir(&dir)
                .unwrap()
                .map(|e| e.unwrap().file_name())
                .collect();
            e.sort();
            e
        };
        let (c, out, err) = run(&dir, args);
        assert_eq!(c, *want, "{what}: exit {c}\n{out}{err}");
        // The cause is wrapped to 60 columns with a 10-space hanging indent; undo it.
        let joined = err.replace("\n          ", " ");
        assert!(joined.contains(text), "{what}: {err}");
        assert!(
            err.contains("failed") && err.contains("cause") && err.contains("remedy"),
            "{what}: operation/cause/remedy: {err}"
        );
        let after = {
            let mut e: Vec<_> = fs::read_dir(&dir)
                .unwrap()
                .map(|e| e.unwrap().file_name())
                .collect();
            e.sort();
            e
        };
        assert_eq!(before, after, "{what}: files were written");
        let cause = joined
            .lines()
            .find(|l| l.trim_start().starts_with("cause"))
            .unwrap_or("")
            .trim();
        println!("MAX | CLI refusal | {what} | exit {c}, nothing written | {cause}");
    }
}

// ---------------------------------------------------------------------------
// Golden files (SPEC §9.5; tests/golden/max/MANIFEST.md)

fn golden() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/golden/max")
}

fn golden_bytes(name: &str) -> Vec<u8> {
    fs::read(golden().join(name)).unwrap()
}

/// Every committed Max golden file decrypts byte-exactly to plaintext.bin.
/// Three Argon2id floor derivations, one at a time.
#[test]
fn golden_max_files_decrypt_byte_exactly() {
    let plain = golden_bytes("plaintext.bin");
    let key = max::read_secret_key_file(
        &golden().join("recipient.key"),
        pw(
            &golden_bytes("recipient.passphrase"),
            Some(&golden_bytes("recipient.keyfile")),
            None,
        ),
    )
    .unwrap();
    let pubkey = MaxPublic::from_bytes(&golden_bytes("recipient.pub")).unwrap();
    assert_eq!(key.public, pubkey, "recipient.key matches recipient.pub");
    let cases: Vec<(&str, Vec<u8>)> = vec![
        (
            "public-key.pqx",
            dec(
                &golden_bytes("public-key.pqx"),
                &MaxIdentity::Secret(&key),
                None,
            )
            .unwrap()
            .1,
        ),
        ("signed.pqx", {
            let (_, out, fp) = dec(
                &golden_bytes("signed.pqx"),
                &MaxIdentity::Secret(&key),
                Some(&pubkey),
            )
            .unwrap();
            assert_eq!(fp, Some(pubkey.fingerprint()));
            out
        }),
        (
            "password-keyfile.pqx",
            dec(
                &golden_bytes("password-keyfile.pqx"),
                &MaxIdentity::Password(pw(
                    &golden_bytes("password-keyfile.passphrase"),
                    Some(&golden_bytes("password-keyfile.keyfile")),
                    None,
                )),
                None,
            )
            .unwrap()
            .1,
        ),
        (
            "password-generated.pqx",
            dec(
                &golden_bytes("password-generated.pqx"),
                &MaxIdentity::Password(pw(
                    &golden_bytes("password-generated.passphrase"),
                    None,
                    None,
                )),
                None,
            )
            .unwrap()
            .1,
        ),
    ];
    for (name, out) in &cases {
        assert!(
            out == &plain,
            "{name}: decrypted bytes differ from plaintext.bin"
        );
        println!(
            "MAX | golden {name} | decrypts byte-exactly to plaintext.bin (70,000 bytes) | ok"
        );
    }
}

/// The golden public-key file matches FORMAT.md §13–§15 field by field.
#[test]
fn golden_max_layout_matches_format_md() {
    let f = golden_bytes("public-key.pqx");
    assert_eq!(&f[0..8], b"PQMAX\x1a\n\0", "magic");
    assert_eq!(u16::from_be_bytes([f[8], f[9]]), 1, "version");
    assert_eq!(f[10], 2, "profile Max");
    assert_eq!(f[11], 0, "flags");
    assert_eq!(
        u32::from_be_bytes(f[92..96].try_into().unwrap()),
        65_536,
        "chunk size at 92"
    );
    assert_eq!(u16::from_be_bytes([f[96], f[97]]), 1, "stanza count at 96");
    assert_eq!(f[98], 0x11, "stanza type at 98");
    assert_eq!(
        u32::from_be_bytes(f[99..103].try_into().unwrap()),
        38_146,
        "stanza length at 99"
    );
    assert_eq!(
        f[103 + 37_893],
        0x04,
        "ECDH P-521 ephemeral point at body offset 37,893 is uncompressed"
    );
    let h = max::parse_header(&mut &f[..]).unwrap();
    assert_eq!(h.raw.len(), 38_377, "header = 98 + 5 + 38,146 + 128");
    // chunk 0 full (65,552), chunk 1 = rest of the Padmé stream + tag, then the 64-byte file tag.
    let meta_len = Metadata {
        name: "plaintext.bin".into(),
        size: 70_000,
        mtime_secs: 1_765_670_400,
        mtime_nanos: 0,
    }
    .encode()
    .len() as u64;
    let stream = padme(meta_len + 70_000);
    assert_eq!(
        f.len() as u64,
        38_377 + stream + 2 * 16 + 64,
        "header + Padmé stream + 2 GCM tags + file tag"
    );
    let (n, last) = max::layout(38_377, f.len() as u64, false).unwrap();
    assert_eq!((n, last as u64), (2, stream - 65_536 + 16));
    let s = golden_bytes("signed.pqx");
    assert_eq!(s[11], 0x01, "signed flag");
    assert_eq!(
        s.len(),
        f.len() + max::SIG_BLOCK_LEN,
        "signature block 34,631 bytes"
    );
    let p = golden_bytes("password-generated.pqx");
    assert_eq!(p[98], 0x12, "password stanza type");
    assert_eq!(u32::from_be_bytes(p[99..103].try_into().unwrap()), 169);
    assert_eq!(
        p[103 + 48],
        0x00,
        "factors: none (generated passphrase alone)"
    );
    let k = golden_bytes("password-keyfile.pqx");
    assert_eq!(k[103 + 48], 0x01, "factors: key file");
    for (off, want, what) in [
        (103 + 32, 2_097_152u32, "m KiB"),
        (103 + 36, 4, "t"),
        (103 + 40, 4, "p"),
        (103 + 44, 600_000, "PBKDF2 iterations"),
    ] {
        assert_eq!(
            u32::from_be_bytes(k[off..off + 4].try_into().unwrap()),
            want,
            "{what}"
        );
    }
    println!(
        "MAX | golden layout | public-key.pqx {} bytes = header 38,377 + Padmé stream {stream} + 2 tags + file tag 64; signed.pqx adds 34,631; password stanzas 169 bytes with factors 0x00 / 0x01 and floor parameters | matches FORMAT.md §13-§15",
        f.len()
    );
}
