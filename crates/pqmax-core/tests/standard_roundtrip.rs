//! Standard-profile round trips (SPEC §9.3), golden files (§9.5) and the
//! inherited rules from docs/DECISIONS.md. Output lines start with `RT |`.
#![forbid(unsafe_code)]

mod common;

use std::io::Read;
use std::path::PathBuf;
use std::time::Instant;

use aws_lc_rs::{agreement, digest, kem};
use common::*;
use pqmax_core::format::{self, Stanza};
use pqmax_core::keys::{PublicBundle, SecretBundle};
use pqmax_core::payload::{self, Destination, EncryptRequest, Identity, Metadata, RecipientSpec};
use pqmax_core::{CHUNK_SIZE, Error, PBKDF2_MAX_ITERATIONS, PBKDF2_MIN_ITERATIONS};

#[test]
fn sizes_public_key() {
    let k = key(false);
    let meta_len = meta("sizes.bin", 0).encode().len();
    let mut sizes = vec![0usize, 1, 65_535, 65_536, 65_537, 3 * 65_536];
    // Plaintext-stream boundaries (metadata + contents) at, just below and above a chunk.
    sizes.extend([
        CHUNK_SIZE - meta_len - 1,
        CHUNK_SIZE - meta_len,
        CHUNK_SIZE - meta_len + 1,
        2 * CHUNK_SIZE - meta_len,
    ]);
    for n in sizes {
        let data = content(n, 7);
        let m = meta("sizes.bin", n);
        let ct = encrypt_mem(&pub_req(&k), &m, &data);
        let (m2, pt) = decrypt_mem(&ct, &Identity::Secret(&k), None).unwrap();
        assert_eq!(pt, data, "size {n}");
        assert_eq!(m2, m);
        let chunks = (meta_len + n).div_ceil(CHUNK_SIZE);
        println!(
            "RT | public key | size {n} | {chunks} chunk(s) | file {} bytes | ok",
            ct.len()
        );
    }
}

#[test]
fn file_api_restores_name_and_mtime() {
    let k = key(false);
    let dir = scratch("rt-file");
    let src = dir.join("report.txt");
    std::fs::write(&src, content(100_000, 3)).unwrap();
    let enc = dir.join("report.pqx");
    payload::encrypt_file(&src, &enc, &pub_req(&k)).unwrap();
    let out = dir.join("out");
    std::fs::create_dir(&out).unwrap();
    let (p, d) = payload::decrypt_file(
        &enc,
        &Destination::Dir(out.clone()),
        &Identity::Secret(&k),
        None,
    )
    .unwrap();
    assert_eq!(p, out.join("report.txt"));
    assert_eq!(d.meta.name, "report.txt");
    assert_eq!(d.meta.size, 100_000);
    assert!(d.signer_fingerprint.is_none());
    assert_eq!(std::fs::read(&p).unwrap(), std::fs::read(&src).unwrap());
    let want = std::fs::metadata(&src).unwrap().modified().unwrap();
    assert_eq!(std::fs::metadata(&p).unwrap().modified().unwrap(), want);
    assert_eq!(entries(&out), vec!["report.txt"]);
    // -o naming a file
    let named = dir.join("renamed.bin");
    payload::decrypt_file(
        &enc,
        &Destination::File(named.clone()),
        &Identity::Secret(&k),
        None,
    )
    .unwrap();
    assert_eq!(std::fs::read(&named).unwrap().len(), 100_000);
    // never overwrite
    let again = payload::decrypt_file(
        &enc,
        &Destination::Dir(out.clone()),
        &Identity::Secret(&k),
        None,
    );
    assert!(matches!(again, Err(Error::OutputExists(_))));
    assert_eq!(entries(&out), vec!["report.txt"]);
    println!("RT | file API | name, mtime, -o file, no overwrite | ok");
}

#[test]
fn multiple_recipients() {
    let (a, b, c) = (key(false), key(false), key(false));
    let req = EncryptRequest {
        recipients: vec![
            RecipientSpec::Public(&a.public),
            RecipientSpec::Public(&b.public),
            RecipientSpec::Passphrase {
                passphrase: PASS_A,
                iterations: PBKDF2_MIN_ITERATIONS,
            },
        ],
        signer: None,
        secret_key_file: false,
    };
    let data = content(70_000, 9);
    let ct = encrypt_mem(&req, &meta("multi.bin", data.len()), &data);
    assert_eq!(
        decrypt_mem(&ct, &Identity::Secret(&a), None).unwrap().1,
        data
    );
    assert_eq!(
        decrypt_mem(&ct, &Identity::Secret(&b), None).unwrap().1,
        data
    );
    assert_eq!(
        decrypt_mem(&ct, &Identity::Passphrase(PASS_A), None)
            .unwrap()
            .1,
        data
    );
    assert!(matches!(
        decrypt_mem(&ct, &Identity::Secret(&c), None),
        Err(Error::NoKey)
    ));
    assert!(matches!(
        decrypt_mem(&ct, &Identity::Passphrase(PASS_B), None),
        Err(Error::NoKey)
    ));
    println!("RT | 2 public keys + 1 passphrase | each opens, others refused | ok");
}

#[test]
fn password_recipient() {
    let data = content(65_537, 1);
    let ct = encrypt_mem(&pass_req(PASS_A), &meta("pw.bin", data.len()), &data);
    let t = Instant::now();
    assert_eq!(
        decrypt_mem(&ct, &Identity::Passphrase(PASS_A), None)
            .unwrap()
            .1,
        data
    );
    println!(
        "RT | passphrase (PBKDF2 {PBKDF2_MIN_ITERATIONS}) | decrypt {:.2} s | ok",
        t.elapsed().as_secs_f64()
    );
    assert!(matches!(
        decrypt_mem(&ct, &Identity::Passphrase(PASS_B), None),
        Err(Error::NoKey)
    ));
}

#[test]
fn signed_files() {
    let (to, signer, other) = (key(false), key(true), key(true));
    let req = EncryptRequest {
        recipients: vec![RecipientSpec::Public(&to.public)],
        signer: Some(&signer),
        secret_key_file: false,
    };
    for n in [0usize, 65_536, 200_000] {
        let data = content(n, 5);
        let ct = encrypt_mem(&req, &meta("signed.bin", n), &data);
        assert_eq!(
            decrypt_mem(&ct, &Identity::Secret(&to), Some(&signer.public))
                .unwrap()
                .1,
            data
        );
        assert!(matches!(
            decrypt_mem(&ct, &Identity::Secret(&to), Some(&other.public)),
            Err(Error::Signature(_))
        ));
        assert!(matches!(
            decrypt_mem(&ct, &Identity::Secret(&to), None),
            Err(Error::Signature(_))
        ));
        println!(
            "RT | signed (ML-DSA-87 + ECDSA P-384) | size {n} | right signer ok, wrong signer and missing --signer refused"
        );
    }
    let plain = encrypt_mem(&pub_req(&to), &meta("u.bin", 3), b"abc");
    assert!(matches!(
        decrypt_mem(&plain, &Identity::Secret(&to), Some(&signer.public)),
        Err(Error::Signature(_))
    ));
    let unsigning = key(false);
    let bad = EncryptRequest {
        recipients: vec![RecipientSpec::Public(&to.public)],
        signer: Some(&unsigning),
        secret_key_file: false,
    };
    assert!(matches!(
        payload::encrypt_stream(&bad, &meta("x", 1), &mut &b"x"[..], &mut Vec::new()),
        Err(Error::Signature(_))
    ));
}

/// Key detection (docs/plans/key-detection.md): several candidate signer keys; the
/// one the signature block names is used, none matching is refused, and an
/// unsigned file must get no candidates.
#[test]
fn signed_file_with_several_candidate_signers() {
    let (to, signer, other, third) = (key(false), key(true), key(true), key(true));
    let req = EncryptRequest {
        recipients: vec![RecipientSpec::Public(&to.public)],
        signer: Some(&signer),
        secret_key_file: false,
    };
    let data = content(70_000, 9);
    let ct = encrypt_mem(&req, &meta("signed.bin", data.len()), &data);
    let open = |cands: &[&PublicBundle]| {
        let mut out = Vec::new();
        payload::decrypt_stream_signers(
            &mut &ct[..],
            ct.len() as u64,
            &Identity::Secret(&to),
            cands,
            false,
            &mut out,
        )
        .map(|d| (out, d.signer_fingerprint))
    };
    for cands in [
        vec![&other.public, &signer.public],
        vec![&signer.public, &other.public, &third.public],
    ] {
        let (out, fp) = open(&cands).unwrap();
        assert_eq!(out, data);
        assert_eq!(fp, Some(signer.public.fingerprint()));
    }
    match open(&[&other.public, &third.public]) {
        Err(Error::Signature(m)) => assert!(m.contains("any of the supplied signer keys"), "{m}"),
        r => panic!("expected a signature refusal, got {:?}", r.map(|x| x.1)),
    }
    assert!(matches!(open(&[]), Err(Error::Signature(_))));
    let unsigned_key = key(false);
    assert!(matches!(
        open(&[&signer.public, &unsigned_key.public]),
        Err(Error::Signature(_))
    ));
    let plain = encrypt_mem(&pub_req(&to), &meta("u.bin", 3), b"abc");
    let mut out = Vec::new();
    assert!(matches!(
        payload::decrypt_stream_signers(
            &mut &plain[..],
            plain.len() as u64,
            &Identity::Secret(&to),
            &[&signer.public, &other.public],
            false,
            &mut out,
        ),
        Err(Error::Signature(_))
    ));
    println!(
        "RT | signed, several candidate signers | matching one used (any position); none matching, none given, an unsigning candidate, and candidates for an unsigned file refused | ok"
    );
}

#[test]
fn secret_key_file_roundtrip() {
    let dir = scratch("rt-keyfile");
    let k = key(true);
    let kp = dir.join("me.key");
    payload::write_secret_key_file(&kp, &k, PASS_A, PBKDF2_MIN_ITERATIONS).unwrap();
    let raw = std::fs::read(&kp).unwrap();
    assert!(
        !raw.windows(32).any(|w| w == &k.mlkem_dk[..32]),
        "secret key bytes appear in the clear"
    );
    let back = payload::read_secret_key_file(&kp, PASS_A).unwrap();
    assert_eq!(back.public, k.public);
    assert!(matches!(
        payload::read_secret_key_file(&kp, PASS_B),
        Err(Error::NoKey)
    ));
    // a key file is never decrypted to disk
    let out = dir.join("out");
    std::fs::create_dir(&out).unwrap();
    assert!(matches!(
        payload::decrypt_file(
            &kp,
            &Destination::Dir(out.clone()),
            &Identity::Passphrase(PASS_A),
            None
        ),
        Err(Error::Malformed(_))
    ));
    assert!(entries(&out).is_empty());
    // the reloaded key decrypts
    let data = content(1000, 2);
    let ct = encrypt_mem(&pub_req(&k), &meta("k.bin", data.len()), &data);
    assert_eq!(
        decrypt_mem(&ct, &Identity::Secret(&back), None).unwrap().1,
        data
    );
    println!(
        "RT | secret-key file | write, reload, wrong passphrase refused, never written to disk in clear | ok"
    );
}

/// Deterministic 1 GiB source: a 1 MiB block whose first 8 bytes carry the MiB index.
struct BigSource {
    block: Vec<u8>,
    remaining: u64,
    index: u64,
    pos: usize,
    hash: digest::Context,
}

impl Read for BigSource {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.remaining == 0 {
            return Ok(0);
        }
        if self.pos == self.block.len() {
            self.index += 1;
            self.block[..8].copy_from_slice(&self.index.to_be_bytes());
            self.pos = 0;
        }
        let n = buf
            .len()
            .min(self.block.len() - self.pos)
            .min(self.remaining as usize);
        buf[..n].copy_from_slice(&self.block[self.pos..self.pos + n]);
        self.hash.update(&buf[..n]);
        self.pos += n;
        self.remaining -= n as u64;
        Ok(n)
    }
}

#[test]
fn one_gib_streamed() {
    const SIZE: u64 = 1 << 30;
    let k = key(false);
    let dir = scratch("rt-1gib");
    let enc = dir.join("big.pqx");
    let mut block = content(1 << 20, 11);
    block[..8].copy_from_slice(&0u64.to_be_bytes());
    let mut src = BigSource {
        block,
        remaining: SIZE,
        index: 0,
        pos: 0,
        hash: digest::Context::new(&digest::SHA256),
    };
    let m = meta("big.bin", SIZE as usize);
    let t = Instant::now();
    let mut out = std::io::BufWriter::with_capacity(1 << 20, std::fs::File::create(&enc).unwrap());
    payload::encrypt_stream(&pub_req(&k), &m, &mut src, &mut out).unwrap();
    drop(out);
    let enc_s = t.elapsed().as_secs_f64();
    let want = src.hash.finish();
    let outdir = dir.join("out");
    std::fs::create_dir(&outdir).unwrap();
    let t = Instant::now();
    let (p, _) = payload::decrypt_file(
        &enc,
        &Destination::Dir(outdir.clone()),
        &Identity::Secret(&k),
        None,
    )
    .unwrap();
    let dec_s = t.elapsed().as_secs_f64();
    let mut f = std::io::BufReader::with_capacity(1 << 20, std::fs::File::open(&p).unwrap());
    let mut h = digest::Context::new(&digest::SHA256);
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf).unwrap();
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    assert_eq!(h.finish().as_ref(), want.as_ref());
    println!(
        "RT | 1 GiB streamed (file) | encrypt {enc_s:.1} s ({:.0} MiB/s) | decrypt {dec_s:.1} s ({:.0} MiB/s) | SHA-256 match | measured, includes disk I/O on E:",
        1024.0 / enc_s,
        1024.0 / dec_s
    );
    drop(f);
    let _ = std::fs::remove_file(&p); // free 2 GiB of test scratch on E:
    let _ = std::fs::remove_file(&enc);
}

// ---------------------------------------------------------------------------
// Inherited rules (docs/DECISIONS.md)

/// R12: the CNSA-approved ML-KEM secret comes first in the KDF input. The KEK
/// rebuilt from the stanza's own secrets opens the wrap only in that order.
#[test]
fn rule_cnsa_secret_first() {
    let k = key(false);
    let ct = encrypt_mem(&pub_req(&k), &meta("o.bin", 1), b"o");
    let h = format::parse_header(&mut &ct[..]).unwrap();
    let Stanza::PublicKey {
        ct: kct,
        eph_pub,
        wrapped,
    } = &h.stanzas[0]
    else {
        panic!()
    };
    let ss_k = kem::DecapsulationKey::new(&kem::ML_KEM_1024, &k.mlkem_dk)
        .unwrap()
        .decapsulate(kem::Ciphertext::from(&kct[..]))
        .unwrap();
    let d = agreement::PrivateKey::from_private_key(&agreement::ECDH_P384, &k.ecdh_d).unwrap();
    let ss_e = agreement::agree(
        &d,
        agreement::UnparsedPublicKey::new(&agreement::ECDH_P384, eph_pub),
        (),
        |z| Ok(z.to_vec()),
    )
    .unwrap();
    let info = format::kem_info(kct, eph_pub, &k.public.fingerprint());
    let good =
        format::kem_kek(&h.file_salt, &format::kem_ikm(ss_k.as_ref(), &ss_e), &info).unwrap();
    let mut rev = ss_e.clone();
    rev.extend_from_slice(ss_k.as_ref());
    let bad = format::kem_kek(&h.file_salt, &rev, &info).unwrap();
    assert!(format::unwrap_file_key(&good, wrapped).is_some());
    assert!(format::unwrap_file_key(&bad, wrapped).is_none());
    assert_eq!(&format::kem_ikm(b"AA", b"BB")[..], b"AABB");
    println!("RULE | CNSA-approved secret first (ss_mlkem || ss_ecdh) | ok");
}

/// ML-KEM keys are validated on use: an encapsulation key with an out-of-range
/// coefficient is refused when encrypting.
#[test]
fn rule_malformed_mlkem_key_rejected() {
    let k = key(false);
    let mut bad = k.public.clone();
    bad.mlkem_ek[0] = 0xff;
    bad.mlkem_ek[1] = 0xff; // first 12-bit coefficient = 4095 >= q
    let bytes = bad.to_bytes();
    let reparsed = PublicBundle::from_bytes(&bytes).unwrap();
    let req = EncryptRequest {
        recipients: vec![RecipientSpec::Public(&reparsed)],
        signer: None,
        secret_key_file: false,
    };
    let r = payload::encrypt_stream(&req, &meta("x", 1), &mut &b"x"[..], &mut Vec::new());
    assert!(matches!(r, Err(Error::BadKey(_))), "{r:?}");
    println!("RULE | malformed ML-KEM-1024 key rejected on use | ok");
}

const ITER_OFFSET: usize = 82 + 1 + 4 + 32; // first stanza: type, length, salt, then u32 iterations

#[test]
fn rule_pbkdf2_floor_and_ceiling() {
    for bad in [PBKDF2_MIN_ITERATIONS - 1, PBKDF2_MAX_ITERATIONS + 1] {
        let req = EncryptRequest {
            recipients: vec![RecipientSpec::Passphrase {
                passphrase: PASS_A,
                iterations: bad,
            }],
            signer: None,
            secret_key_file: false,
        };
        assert!(matches!(
            payload::encrypt_stream(&req, &meta("x", 1), &mut &b"x"[..], &mut Vec::new()),
            Err(Error::KdfParams(_))
        ));
    }
    let ct = encrypt_mem(&pass_req(PASS_A), &meta("p.bin", 10), &content(10, 1));
    assert_eq!(
        u32::from_be_bytes(ct[ITER_OFFSET..ITER_OFFSET + 4].try_into().unwrap()),
        PBKDF2_MIN_ITERATIONS
    );
    for (label, stored) in [
        ("below floor", PBKDF2_MIN_ITERATIONS - 1),
        ("above ceiling", PBKDF2_MAX_ITERATIONS + 1),
        ("u32::MAX", u32::MAX),
    ] {
        let mut t = ct.clone();
        t[ITER_OFFSET..ITER_OFFSET + 4].copy_from_slice(&stored.to_be_bytes());
        let start = Instant::now();
        let r = decrypt_mem(&t, &Identity::Passphrase(PASS_A), None);
        let ms = start.elapsed().as_secs_f64() * 1000.0;
        match r {
            Err(Error::KdfParams(m)) => {
                assert!(m.contains("iterations"), "error must name the field: {m}");
                assert!(ms < 100.0, "refusal took {ms:.1} ms");
                println!(
                    "RULE | stored PBKDF2 iterations {stored} ({label}) refused before any derivation in {ms:.2} ms | \"{m}\""
                );
            }
            other => panic!("{label}: {other:?}"),
        }
    }
    assert_eq!(
        decrypt_mem(&ct, &Identity::Passphrase(PASS_A), None)
            .unwrap()
            .1,
        content(10, 1)
    );
    println!("RULE | floor {PBKDF2_MIN_ITERATIONS} accepted; ceiling {PBKDF2_MAX_ITERATIONS} | ok");
}

#[test]
fn rule_unknown_metadata_and_trailing_refused() {
    let m = meta("n.bin", 5);
    let mut rec = m.encode();
    // add an unknown field (tag 0x04) and fix the record length
    rec.extend([0x04, 0x00, 0x01, 0xAA]);
    let len = (rec.len() - 4) as u32;
    rec[..4].copy_from_slice(&len.to_be_bytes());
    assert!(matches!(Metadata::parse(&rec), Err(Error::Metadata(_))));
    let k = key(false);
    let mut ct = encrypt_mem(&pub_req(&k), &m, b"hello");
    ct.push(0);
    assert!(decrypt_mem(&ct, &Identity::Secret(&k), None).is_err());
    for bad in [
        "..",
        "a/b",
        "a\\b",
        "CON",
        "lpt1.txt",
        "x:y",
        "trail.",
        "tab\tname",
        ".pqmax-tmp-1",
    ] {
        assert!(payload::validate_name(bad).is_err(), "{bad}");
    }
    println!("RULE | unknown metadata field, trailing bytes, unsafe stored names refused | ok");
}

#[test]
fn rule_mldsa_empty_context_signatures() {
    // The signature in a signed file verifies under the stable (empty-context) API.
    let (to, s) = (key(false), key(true));
    let msg = b"pqmax rule check";
    let (ml, ec) = payload::sign_message(&s, msg).unwrap();
    let sp = s.public.signing.as_ref().unwrap();
    assert!(
        aws_lc_rs::signature::UnparsedPublicKey::new(
            &aws_lc_rs::signature::ML_DSA_87,
            &sp.mldsa_pk
        )
        .verify(msg, &ml)
        .is_ok()
    );
    assert!(
        aws_lc_rs::signature::UnparsedPublicKey::new(
            &aws_lc_rs::signature::ECDSA_P384_SHA384_FIXED,
            &sp.ecdsa_pub
        )
        .verify(msg, &ec)
        .is_ok()
    );
    let _ = to;
    println!(
        "RULE | ML-DSA-87 signs with an empty context (cross-checked against liboqs in pqmax-kat) | ok"
    );
}

// ---------------------------------------------------------------------------
// Golden files (SPEC §9.5)

fn golden() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/golden/standard")
}

fn golden_pass(name: &str) -> Vec<u8> {
    let s = std::fs::read_to_string(golden().join(name)).unwrap();
    s.trim_end_matches(['\r', '\n']).as_bytes().to_vec()
}

#[test]
fn golden_files_decrypt_byte_exactly() {
    let g = golden();
    let plain = std::fs::read(g.join("plaintext.bin")).unwrap();
    let rk = payload::read_secret_key_file(
        &g.join("recipient.key"),
        &golden_pass("recipient.passphrase"),
    )
    .unwrap();
    let signer = payload::read_public_key_file(&g.join("signer.pub")).unwrap();
    assert_eq!(
        rk.public,
        payload::read_public_key_file(&g.join("recipient.pub")).unwrap()
    );
    let cases: [(&str, Identity<'_>, Option<&PublicBundle>); 3] = [
        ("public-key.pqx", Identity::Secret(&rk), None),
        (
            "password.pqx",
            Identity::Passphrase(b"pqmax golden password stanza 2026"),
            None,
        ),
        ("signed.pqx", Identity::Secret(&rk), Some(&signer)),
    ];
    for (name, id, sig) in cases {
        let f = std::fs::read(g.join(name)).unwrap();
        let (m, pt) = decrypt_mem(&f, &id, sig).unwrap();
        assert_eq!(pt, plain, "{name}");
        assert_eq!(m.name, "plaintext.bin");
        println!(
            "GOLDEN | {name} | {} bytes | decrypts byte-exactly",
            f.len()
        );
    }
}

/// Parses golden public-key.pqx field by field at the offsets FORMAT.md gives.
#[test]
fn golden_header_layout_matches_format_md() {
    let f = std::fs::read(golden().join("public-key.pqx")).unwrap();
    assert_eq!(&f[0..8], b"PQMAX\x1a\n\0", "magic");
    assert_eq!(u16::from_be_bytes([f[8], f[9]]), 1, "version");
    assert_eq!(f[10], 1, "profile Standard");
    assert_eq!(f[11], 0, "flags");
    assert_eq!(
        u32::from_be_bytes(f[76..80].try_into().unwrap()),
        65_536,
        "chunk size"
    );
    assert_eq!(u16::from_be_bytes([f[80], f[81]]), 1, "stanza count");
    assert_eq!(f[82], 0x01, "stanza type");
    assert_eq!(
        u32::from_be_bytes(f[83..87].try_into().unwrap()),
        1745,
        "stanza length"
    );
    assert_eq!(f[87 + 1568], 0x04, "ephemeral P-384 point is uncompressed");
    let header_len = 87 + 1745 + 48;
    let h = format::parse_header(&mut &f[..]).unwrap();
    assert_eq!(h.raw.len(), header_len);
    assert_eq!(&h.file_salt[..], &f[12..44]);
    assert_eq!(&h.payload_salt[..], &f[44..76]);
    assert_eq!(&h.mac[..], &f[header_len - 48..header_len]);
    let plain_len = std::fs::read(golden().join("plaintext.bin")).unwrap().len();
    let stream = 4 + 3 + "plaintext.bin".len() + 3 + 8 + 3 + 12 + plain_len;
    let chunks = stream.div_ceil(65_536);
    assert_eq!(
        f.len(),
        header_len + stream + 16 * chunks + 48,
        "header + chunks + file tag"
    );
    println!(
        "GOLDEN | public-key.pqx | header {header_len} bytes, {chunks} chunk(s), file tag 48 | layout matches FORMAT.md"
    );
}

#[test]
fn golden_keys_have_expected_fingerprints() {
    let g = golden();
    let text = std::fs::read_to_string(g.join("MANIFEST.md")).unwrap();
    for name in ["recipient.pub", "signer.pub"] {
        let fp = pqmax_core::hex(
            &payload::read_public_key_file(&g.join(name))
                .unwrap()
                .fingerprint(),
        );
        assert!(
            text.contains(&fp),
            "{name} fingerprint {fp} not in MANIFEST.md"
        );
    }
    let _: Option<SecretBundle> = None;
}
