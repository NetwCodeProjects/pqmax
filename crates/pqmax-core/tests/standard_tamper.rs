//! Tamper suite for Standard v1 files (SPEC §9.3).
//!
//! Every case goes through `payload::decrypt_file` (the same path the CLI uses)
//! into an output folder of its own. Every case must be refused, and afterwards
//! the output folder must be empty and the input folder must hold only the
//! tampered input: no output file and no `.pqmax-tmp-*` file, checked on disk.
//!
//! Ctrl+C and a hard kill during a large decrypt need a separate process; they
//! are in `crates/pqmax-cli/tests/cli.rs` (`ctrl_c_during_large_decrypt_*`).
//!
//! Output lines start with `TAMPER` and are copied into the milestone evidence.
//! Every line that reports refused cases also states the on-disk result (M3:
//! the owner asked for it on every password-stanza and signed-file line, not
//! only the public-key lines). `Bench::refuse` asserts it for each case and
//! counts the checks in `DISK_CHECKS`.
#![forbid(unsafe_code)]

mod common;

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use common::*;
use pqmax_core::format::parse_header;
use pqmax_core::keys::PublicBundle;
use pqmax_core::payload::{
    self, Destination, EncryptRequest, FILE_TAG_LEN, Identity, RecipientSpec, SIG_BLOCK_LEN,
};
use pqmax_core::{CHUNK_CT_SIZE, Error, PBKDF2_MAX_ITERATIONS, PBKDF2_MIN_ITERATIONS};

const THREADS: usize = 4;
/// Cases whose on-disk state (no output, no temp file) was checked.
static DISK_CHECKS: AtomicU64 = AtomicU64::new(0);
/// Byte offset of the iterations field of the first password stanza (FORMAT.md §3.2).
const ITER_OFFSET: usize = 82 + 1 + 4 + 32;

fn class(e: &Error) -> &'static str {
    match e {
        Error::Io(..) => "Io",
        Error::Malformed(_) => "Malformed",
        Error::Unsupported(_) => "Unsupported",
        Error::KdfParams(_) => "KdfParams",
        Error::NoKey => "NoKey",
        Error::BadKey(_) => "BadKey",
        Error::HeaderAuth => "HeaderAuth",
        Error::Chunk(_) => "Chunk",
        Error::FileTag => "FileTag",
        Error::Metadata(_) => "Metadata",
        Error::Signature(_) => "Signature",
        Error::Truncated => "Truncated",
        Error::OutputExists(_) => "OutputExists",
        Error::Passphrase(_) => "Passphrase",
        Error::Crypto(_) => "Crypto",
    }
}

/// One input file and one empty output folder.
struct Bench {
    dir: PathBuf,
    input: PathBuf,
    out: PathBuf,
}

impl Bench {
    fn new(name: &str) -> Self {
        let dir = scratch(name);
        let out = dir.join("out");
        fs::create_dir(&out).unwrap();
        Bench {
            input: dir.join("in.pqx"),
            dir,
            out,
        }
    }

    /// Writes `bytes`, decrypts, and checks the refusal on disk.
    /// `to_file` uses `-o <file>` instead of restoring the stored name.
    fn refuse(
        &self,
        bytes: &[u8],
        id: &Identity<'_>,
        signer: Option<&PublicBundle>,
        to_file: bool,
        what: &str,
    ) -> Error {
        fs::write(&self.input, bytes).unwrap();
        let dest = if to_file {
            Destination::File(self.out.join("named.bin"))
        } else {
            Destination::Dir(self.out.clone())
        };
        let e = match payload::decrypt_file(&self.input, &dest, id, signer) {
            Ok((p, _)) => panic!(
                "{what}: tampered file was accepted and written to {}",
                p.display()
            ),
            Err(e) => e,
        };
        let left = entries(&self.out);
        assert!(
            left.is_empty(),
            "{what}: refused with {e} but left {left:?} in the output folder"
        );
        let mut here = entries(&self.dir);
        here.sort();
        assert_eq!(
            here,
            ["in.pqx", "out"],
            "{what}: stray files in the input folder"
        );
        DISK_CHECKS.fetch_add(1, Ordering::Relaxed);
        if let Identity::Passphrase(p) = id {
            let msg = format!("{e} {e:?}");
            assert!(
                !msg.contains(std::str::from_utf8(p).unwrap()),
                "{what}: error text contains the passphrase"
            );
        }
        e
    }
}

type Region = (usize, usize, &'static str);

#[derive(Default)]
struct Flips {
    tally: BTreeMap<(usize, &'static str), u64>,
    cases: u64,
    max: Duration,
    max_bit: usize,
}

/// Flips every bit in `bits` (one case per bit), in `THREADS` threads.
fn flip_bits(
    name: &str,
    file: &[u8],
    bits: std::ops::Range<usize>,
    regions: &[Region],
    id: &Identity<'_>,
    signer: Option<&PublicBundle>,
) -> Flips {
    let parts: Vec<Flips> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..THREADS)
            .map(|t| {
                let bits = bits.clone();
                s.spawn(move || {
                    let bench = Bench::new(&format!("{name}-{t}"));
                    let mut f = Flips::default();
                    let mut buf = file.to_vec();
                    for bit in bits.filter(|b| b % THREADS == t) {
                        let byte = bit / 8;
                        buf[byte] ^= 1 << (bit % 8);
                        let t0 = Instant::now();
                        let e = bench.refuse(&buf, id, signer, false, &format!("{name} bit {bit}"));
                        let el = t0.elapsed();
                        buf[byte] ^= 1 << (bit % 8);
                        let r = regions
                            .iter()
                            .position(|r| byte >= r.0 && byte < r.1)
                            .expect("every byte is in a region");
                        *f.tally.entry((r, class(&e))).or_default() += 1;
                        f.cases += 1;
                        if el > f.max {
                            f.max = el;
                            f.max_bit = bit;
                        }
                    }
                    f
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let mut all = Flips::default();
    for p in parts {
        for (k, v) in p.tally {
            *all.tally.entry(k).or_default() += v;
        }
        all.cases += p.cases;
        if p.max > all.max {
            all.max = p.max;
            all.max_bit = p.max_bit;
        }
    }
    all
}

fn print_tally(label: &str, f: &Flips, regions: &[Region]) {
    for (i, r) in regions.iter().enumerate() {
        let classes: Vec<String> = f
            .tally
            .iter()
            .filter(|((ri, _), _)| *ri == i)
            .map(|((_, c), n)| format!("{c} {n}"))
            .collect();
        if !classes.is_empty() {
            println!(
                "TAMPER | {label} | bytes {}..{} {} | {}",
                r.0,
                r.1,
                r.2,
                classes.join(", ")
            );
        }
    }
}

fn pub_regions(header_len: usize, total: usize) -> Vec<Region> {
    assert_eq!(
        header_len, 1880,
        "one public-key stanza: header is 1880 bytes (FORMAT.md)"
    );
    vec![
        (0, 8, "magic"),
        (8, 10, "version"),
        (10, 11, "profile"),
        (11, 12, "flags"),
        (12, 44, "file salt"),
        (44, 76, "payload salt"),
        (76, 80, "chunk size"),
        (80, 82, "stanza count"),
        (82, 83, "stanza type"),
        (83, 87, "stanza length"),
        (87, 1655, "ML-KEM-1024 ciphertext"),
        (1655, 1752, "ECDH P-384 ephemeral"),
        (1752, 1832, "wrapped file key"),
        (1832, 1880, "header MAC"),
        (1880, total - FILE_TAG_LEN, "chunk 0"),
        (total - FILE_TAG_LEN, total, "file tag"),
    ]
}

fn header_len(file: &[u8]) -> usize {
    parse_header(&mut &file[..]).unwrap().raw.len()
}

/// Splits a file into (header, chunk ciphertexts, rest after the chunks).
fn split(file: &[u8], signed: bool) -> (&[u8], Vec<&[u8]>, &[u8]) {
    let h = header_len(file);
    let (n, last) = payload::layout(h as u64, file.len() as u64, signed).unwrap();
    let mut chunks = Vec::new();
    let mut at = h;
    for i in 0..n {
        let len = if i == n - 1 { last } else { CHUNK_CT_SIZE };
        chunks.push(&file[at..at + len]);
        at += len;
    }
    (&file[..h], chunks, &file[at..])
}

fn join(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

#[test]
fn exhaustive_bit_flips_public_key_file() {
    let k = key(false);
    let data = content(100, 1);
    let file = encrypt_mem(&pub_req(&k), &meta("small.bin", 100), &data);
    let regions = pub_regions(header_len(&file), file.len());
    let t0 = Instant::now();
    let f = flip_bits(
        "flip-pub",
        &file,
        0..file.len() * 8,
        &regions,
        &Identity::Secret(&k),
        None,
    );
    assert_eq!(f.cases, file.len() as u64 * 8);
    print_tally("public-key file, every single-bit flip", &f, &regions);
    println!(
        "TAMPER | public-key file ({} bytes, 100-byte content) | {} single-bit flips | {} refused, 0 accepted, 0 outputs or temp files left | {:.1} s on {THREADS} threads (measured) | slowest case {:.1} ms",
        file.len(),
        f.cases,
        f.cases,
        t0.elapsed().as_secs_f64(),
        f.max.as_secs_f64() * 1e3
    );
}

#[test]
fn exhaustive_bit_flips_signature_block_and_file_tag() {
    let k = key(false);
    let s = key(true);
    let data = content(100, 2);
    let req = EncryptRequest {
        recipients: vec![RecipientSpec::Public(&k.public)],
        signer: Some(&s),
        secret_key_file: false,
    };
    let file = encrypt_mem(&req, &meta("signed.bin", 100), &data);
    let total = file.len();
    let sig_at = total - SIG_BLOCK_LEN;
    let tag_at = sig_at - FILE_TAG_LEN;
    let regions: Vec<Region> = vec![
        (tag_at, sig_at, "file tag"),
        (sig_at, total, "signature block"),
    ];
    let t0 = Instant::now();
    let f = flip_bits(
        "flip-sig",
        &file,
        tag_at * 8..total * 8,
        &regions,
        &Identity::Secret(&k),
        Some(&s.public),
    );
    assert_eq!(f.cases, (total - tag_at) as u64 * 8);
    print_tally(
        "signed file, every bit of file tag and signature block",
        &f,
        &regions,
    );
    println!(
        "TAMPER | signed file ({total} bytes) | {} single-bit flips in the last {} bytes | {} refused, 0 accepted | {:.1} s (measured) | no output file, no temp file (checked on disk after each case)",
        f.cases,
        total - tag_at,
        f.cases,
        t0.elapsed().as_secs_f64()
    );
}

#[test]
fn exhaustive_bit_flips_password_stanza_at_floor() {
    let data = content(100, 3);
    let file = encrypt_mem(&pass_req(PASS_A), &meta("pw.bin", 100), &data);
    let start = 82;
    let end = 82 + 1 + 4 + 116;
    let iters = u32::from_be_bytes(file[ITER_OFFSET..ITER_OFFSET + 4].try_into().unwrap());
    assert_eq!(
        iters, PBKDF2_MIN_ITERATIONS,
        "test file uses the real floor"
    );
    let regions: Vec<Region> = vec![
        (82, 83, "stanza type"),
        (83, 87, "stanza length"),
        (87, ITER_OFFSET, "PBKDF2 salt"),
        (ITER_OFFSET, ITER_OFFSET + 4, "iterations"),
        (ITER_OFFSET + 4, end, "wrapped file key"),
    ];
    let t0 = Instant::now();
    let f = flip_bits(
        "flip-pw",
        &file,
        start * 8..end * 8,
        &regions,
        &Identity::Passphrase(PASS_A),
        None,
    );
    assert_eq!(f.cases, (end - start) as u64 * 8);
    print_tally(
        "password stanza at PBKDF2 600,000, every single-bit flip",
        &f,
        &regions,
    );
    let worst_iters = {
        let mut b = file.clone();
        b[f.max_bit / 8] ^= 1 << (f.max_bit % 8);
        u32::from_be_bytes(b[ITER_OFFSET..ITER_OFFSET + 4].try_into().unwrap())
    };
    println!(
        "TAMPER | password stanza ({} bytes incl. type and length) | {} single-bit flips | {} refused, 0 accepted | {:.1} s on {THREADS} threads (measured) | no output file, no temp file (checked on disk after each case)",
        end - start,
        f.cases,
        f.cases,
        t0.elapsed().as_secs_f64()
    );
    println!(
        "TAMPER | password stanza | maximum duration of one case {:.2} s (measured) at bit {} (byte {}), stored iterations {} | ceiling {} bounds this",
        f.max.as_secs_f64(),
        f.max_bit,
        f.max_bit / 8,
        worst_iters,
        PBKDF2_MAX_ITERATIONS
    );
}

#[test]
fn truncation_at_every_chunk_boundary_and_mid_chunk() {
    let k = key(false);
    let s = key(true);
    let data = content(3 * 65_536, 4);
    for signed in [false, true] {
        let req = EncryptRequest {
            recipients: vec![RecipientSpec::Public(&k.public)],
            signer: if signed { Some(&s) } else { None },
            secret_key_file: false,
        };
        let file = encrypt_mem(&req, &meta("big.bin", data.len()), &data);
        let total = file.len();
        let h = header_len(&file);
        let (_, chunks, _) = split(&file, signed);
        let mut cuts = vec![
            0,
            1,
            7,
            8,
            12,
            81,
            82,
            100,
            1000,
            h - FILE_TAG_LEN,
            h - 1,
            h,
        ];
        for (i, c) in chunks.iter().enumerate() {
            let b = h + i * CHUNK_CT_SIZE;
            cuts.extend([b, b + 1, b + 16, b + CHUNK_CT_SIZE / 2, b + c.len() - 1]);
        }
        let tag_end = h + chunks.iter().map(|c| c.len()).sum::<usize>() + FILE_TAG_LEN;
        cuts.extend([tag_end - FILE_TAG_LEN, tag_end - 24, tag_end - 1]);
        if signed {
            cuts.extend([
                tag_end,
                tag_end + 1,
                tag_end + SIG_BLOCK_LEN / 2,
                total - 16,
                total - 1,
            ]);
        } else {
            cuts.push(total - 1);
        }
        cuts.sort();
        cuts.dedup();
        cuts.retain(|&c| c < total);
        let bench = Bench::new("trunc");
        let mut tally: BTreeMap<&str, u64> = BTreeMap::new();
        for (n, &c) in cuts.iter().enumerate() {
            let e = bench.refuse(
                &file[..c],
                &Identity::Secret(&k),
                if signed { Some(&s.public) } else { None },
                n % 2 == 1,
                &format!("truncate to {c}"),
            );
            *tally.entry(class(&e)).or_default() += 1;
        }
        println!(
            "TAMPER | truncation ({}, {} chunks, {total} bytes) | {} cut points (every chunk boundary, mid-chunk, header, tag{}) | all refused: {:?} | no output file, no temp file (checked on disk after each case)",
            if signed { "signed" } else { "unsigned" },
            chunks.len(),
            cuts.len(),
            if signed { ", signature block" } else { "" },
            tally
        );
    }
}

#[test]
fn chunks_dropped_duplicated_reordered_spliced() {
    let k = key(false);
    let data = content(3 * 65_536, 5);
    let m = meta("big.bin", data.len());
    let a = encrypt_mem(&pub_req(&k), &m, &data);
    let b = encrypt_mem(&pub_req(&k), &m, &data);
    let (h, ch, rest) = split(&a, false);
    let (_, ch_b, _) = split(&b, false);
    let n = ch.len();
    assert_eq!(n, 4);
    let mut cases: Vec<(String, Vec<u8>)> = Vec::new();
    for i in 0..n {
        let mut v: Vec<&[u8]> = ch.clone();
        v.remove(i);
        cases.push((format!("drop chunk {i}"), join(&[h, &v.concat(), rest])));
        let mut v: Vec<&[u8]> = ch.clone();
        v.insert(i, ch[i]);
        cases.push((
            format!("duplicate chunk {i}"),
            join(&[h, &v.concat(), rest]),
        ));
        let mut v: Vec<&[u8]> = ch.clone();
        v[i] = ch_b[i];
        cases.push((
            format!("chunk {i} from another file to the same key"),
            join(&[h, &v.concat(), rest]),
        ));
    }
    for i in 0..n - 1 {
        let mut v: Vec<&[u8]> = ch.clone();
        v.swap(i, i + 1);
        cases.push((
            format!("swap chunks {i} and {}", i + 1),
            join(&[h, &v.concat(), rest]),
        ));
    }
    let mut v: Vec<&[u8]> = ch.clone();
    v.reverse();
    cases.push(("reverse all chunks".into(), join(&[h, &v.concat(), rest])));
    let mut v: Vec<&[u8]> = ch.clone();
    v.rotate_right(1);
    cases.push((
        "last chunk moved to the front".into(),
        join(&[h, &v.concat(), rest]),
    ));
    let mut v: Vec<&[u8]> = ch[..n - 1].to_vec();
    v.push(ch[n - 2]);
    cases.push((
        "last chunk replaced by a copy of the one before".into(),
        join(&[h, &v.concat(), rest]),
    ));
    let bench = Bench::new("chunks");
    let mut tally: BTreeMap<&str, u64> = BTreeMap::new();
    for (what, bytes) in &cases {
        let e = bench.refuse(bytes, &Identity::Secret(&k), None, false, what);
        *tally.entry(class(&e)).or_default() += 1;
    }
    println!(
        "TAMPER | chunks dropped, duplicated, swapped, reordered, spliced from another file | {} cases | all refused: {:?} | no output file, no temp file (checked on disk after each case)",
        cases.len(),
        tally
    );
}

#[test]
fn headers_stanzas_tags_and_signature_blocks_swapped() {
    let k1 = key(false);
    let k2 = key(false);
    let s = key(true);
    let data = content(70_000, 6);
    let m = meta("f.bin", data.len());
    let a = encrypt_mem(&pub_req(&k1), &m, &data);
    let b = encrypt_mem(&pub_req(&k1), &m, &data);
    let ha = header_len(&a);
    let hb = header_len(&b);
    let mut cases: Vec<(String, Vec<u8>, Option<&PublicBundle>)> = vec![
        (
            "header of file A with the body of file B (same key)".into(),
            join(&[&a[..ha], &b[hb..]]),
            None,
        ),
        (
            "header of file B with the body of file A (same key)".into(),
            join(&[&b[..hb], &a[ha..]]),
            None,
        ),
        (
            "file tag of file B on file A".into(),
            join(&[&a[..a.len() - FILE_TAG_LEN], &b[b.len() - FILE_TAG_LEN..]]),
            None,
        ),
    ];
    // Stanza of B transplanted into A's header (A's MAC kept).
    let mut t = a.clone();
    t[82..1832].copy_from_slice(&b[82..1832]);
    cases.push((
        "public-key stanza of file B in the header of file A".into(),
        t,
        None,
    ));
    // Two recipients, stanzas in the other order.
    let two = EncryptRequest {
        recipients: vec![
            RecipientSpec::Public(&k1.public),
            RecipientSpec::Public(&k2.public),
        ],
        signer: None,
        secret_key_file: false,
    };
    let c = encrypt_mem(&two, &m, &data);
    let st = 5 + 1745;
    let mut sw = c.clone();
    sw[82..82 + st].copy_from_slice(&c[82 + st..82 + 2 * st]);
    sw[82 + st..82 + 2 * st].copy_from_slice(&c[82..82 + st]);
    cases.push((
        "two public-key stanzas in swapped order".into(),
        sw.clone(),
        None,
    ));
    // k2's stanza duplicated over k1's slot.
    let mut dup = c.clone();
    dup[82..82 + st].copy_from_slice(&c[82 + st..82 + 2 * st]);
    cases.push(("second stanza duplicated over the first".into(), dup, None));
    // Signed files: signature block of another file by the same signer.
    let sreq = EncryptRequest {
        recipients: vec![RecipientSpec::Public(&k1.public)],
        signer: Some(&s),
        secret_key_file: false,
    };
    let sa = encrypt_mem(&sreq, &m, &data);
    let sb = encrypt_mem(&sreq, &m, &data);
    cases.push((
        "signature block of another file by the same signer".into(),
        join(&[
            &sa[..sa.len() - SIG_BLOCK_LEN],
            &sb[sb.len() - SIG_BLOCK_LEN..],
        ]),
        Some(&s.public),
    ));
    cases.push((
        "signature block removed, signed flag kept".into(),
        sa[..sa.len() - SIG_BLOCK_LEN].to_vec(),
        Some(&s.public),
    ));
    let mut unflag = sa[..sa.len() - SIG_BLOCK_LEN].to_vec();
    unflag[11] &= !0x01;
    cases.push((
        "signature block removed and signed flag cleared".into(),
        unflag,
        None,
    ));

    let bench = Bench::new("swaps");
    let mut tally: BTreeMap<&str, u64> = BTreeMap::new();
    for (what, bytes, signer) in &cases {
        let e = bench.refuse(bytes, &Identity::Secret(&k1), *signer, false, what);
        *tally.entry(class(&e)).or_default() += 1;
    }
    // The k2 holder must also be refused on the swapped-order file.
    let e = bench.refuse(
        &sw,
        &Identity::Secret(&k2),
        None,
        false,
        "swapped stanzas opened by the second recipient",
    );
    *tally.entry(class(&e)).or_default() += 1;

    // Password stanza transplanted between two files with the same passphrase:
    // the stanza opens (same salt, same passphrase), so only the header MAC can catch it.
    let pa = encrypt_mem(&pass_req(PASS_A), &m, &data);
    let pb = encrypt_mem(&pass_req(PASS_A), &m, &data);
    let mut pt = pa.clone();
    pt[82..82 + 121].copy_from_slice(&pb[82..82 + 121]);
    let e = bench.refuse(
        &pt,
        &Identity::Passphrase(PASS_A),
        None,
        false,
        "password stanza of file B in file A",
    );
    assert!(
        matches!(e, Error::HeaderAuth),
        "transplanted password stanza must fail the header MAC, got {e}"
    );
    *tally.entry(class(&e)).or_default() += 1;
    println!(
        "TAMPER | headers, stanzas, file tags and signature blocks swapped between files | {} cases | all refused: {:?} | no output file, no temp file (checked on disk after each case)",
        cases.len() + 2,
        tally
    );
}

#[test]
fn appended_bytes() {
    let k = key(false);
    let s = key(true);
    let data = content(70_000, 7);
    let m = meta("f.bin", data.len());
    let plain = encrypt_mem(&pub_req(&k), &m, &data);
    let sreq = EncryptRequest {
        recipients: vec![RecipientSpec::Public(&k.public)],
        signer: Some(&s),
        secret_key_file: false,
    };
    let signed = encrypt_mem(&sreq, &m, &data);
    let (_, ch, _) = split(&plain, false);
    let last = ch[ch.len() - 1].to_vec();
    let tails: Vec<(&str, Vec<u8>)> = vec![
        ("1 zero byte", vec![0]),
        ("16 bytes", vec![0xAA; 16]),
        ("47 bytes", vec![0x55; 47]),
        ("48 bytes (a tag's length)", vec![0; 48]),
        (
            "the file tag again",
            plain[plain.len() - FILE_TAG_LEN..].to_vec(),
        ),
        ("the last chunk again", last),
        ("a full chunk of zeros", vec![0; CHUNK_CT_SIZE]),
    ];
    let bench = Bench::new("append");
    let mut tally: BTreeMap<&str, u64> = BTreeMap::new();
    let mut n = 0;
    for (what, tail) in &tails {
        for (kind, base, signer) in [
            ("unsigned", &plain, None),
            ("signed", &signed, Some(&s.public)),
        ] {
            let e = bench.refuse(
                &join(&[base, tail]),
                &Identity::Secret(&k),
                signer,
                false,
                &format!("{kind} + {what}"),
            );
            *tally.entry(class(&e)).or_default() += 1;
            n += 1;
        }
    }
    println!(
        "TAMPER | bytes appended (1, 16, 47, 48, tag, last chunk, full chunk; signed and unsigned) | {n} cases | all refused: {tally:?} | no output file, no temp file (checked on disk after each case)"
    );
}

#[test]
fn stored_iterations_below_floor_and_above_ceiling() {
    let data = content(1000, 8);
    let file = encrypt_mem(&pass_req(PASS_A), &meta("pw.bin", 1000), &data);
    let bench = Bench::new("iters");
    for v in [
        0u32,
        1,
        100_000,
        PBKDF2_MIN_ITERATIONS - 1,
        PBKDF2_MAX_ITERATIONS + 1,
        1 << 30,
        u32::MAX,
    ] {
        let mut t = file.clone();
        t[ITER_OFFSET..ITER_OFFSET + 4].copy_from_slice(&v.to_be_bytes());
        let t0 = Instant::now();
        let e = bench.refuse(
            &t,
            &Identity::Passphrase(PASS_A),
            None,
            false,
            &format!("iterations {v}"),
        );
        let el = t0.elapsed();
        assert!(
            matches!(e, Error::KdfParams(_)),
            "iterations {v}: expected KdfParams, got {e}"
        );
        let msg = e.to_string();
        assert!(
            msg.contains("iterations") && msg.contains("stanza 0"),
            "iterations {v}: message must name the field: {msg}"
        );
        assert!(
            el < Duration::from_millis(500),
            "iterations {v}: refused after {el:?}; must be before any derivation"
        );
        println!(
            "TAMPER | stored iterations {v} | refused before any derivation in {:.1} ms (measured, incl. file I/O) | \"{msg}\" | no output file, no temp file (checked on disk after each case)",
            el.as_secs_f64() * 1e3
        );
    }
}

/// (what, file, identity, --signer, expected error class)
type WrongCase<'a> = (
    &'a str,
    &'a Vec<u8>,
    Identity<'a>,
    Option<&'a PublicBundle>,
    &'a str,
);

#[test]
fn wrong_key_and_wrong_password() {
    let k = key(false);
    let other = key(false);
    let s = key(true);
    let s2 = key(true);
    let data = content(70_000, 9);
    let m = meta("f.bin", data.len());
    let pk = encrypt_mem(&pub_req(&k), &m, &data);
    let pw = encrypt_mem(&pass_req(PASS_A), &m, &data);
    let sreq = EncryptRequest {
        recipients: vec![RecipientSpec::Public(&k.public)],
        signer: Some(&s),
        secret_key_file: false,
    };
    let signed = encrypt_mem(&sreq, &m, &data);
    let bench = Bench::new("wrong");
    let cases: Vec<WrongCase<'_>> = vec![
        (
            "public-key file, wrong secret key",
            &pk,
            Identity::Secret(&other),
            None,
            "NoKey",
        ),
        (
            "public-key file, a passphrase",
            &pk,
            Identity::Passphrase(PASS_A),
            None,
            "NoKey",
        ),
        (
            "password file, wrong passphrase",
            &pw,
            Identity::Passphrase(PASS_B),
            None,
            "NoKey",
        ),
        (
            "password file, a secret key",
            &pw,
            Identity::Secret(&k),
            None,
            "NoKey",
        ),
        (
            "signed file, another signer's public key",
            &signed,
            Identity::Secret(&k),
            Some(&s2.public),
            "Signature",
        ),
        (
            "signed file, --signer key without signature keys",
            &signed,
            Identity::Secret(&k),
            Some(&other.public),
            "Signature",
        ),
        (
            "signed file, signer of the wrong recipient key",
            &signed,
            Identity::Secret(&other),
            Some(&s.public),
            "NoKey",
        ),
    ];
    for (what, bytes, id, signer, want) in &cases {
        let e = bench.refuse(bytes, id, *signer, false, what);
        assert_eq!(class(&e), *want, "{what}: {e}");
        println!(
            "TAMPER | {what} | refused: {} | \"{e}\" | no output file, no temp file (checked on disk after each case)",
            class(&e)
        );
    }
}

/// Test passphrases for the password-stanza limit (test data only).
const PASS_C: &[u8] = b"pqmax test passphrase charlie 0003";
const PASS_D: &[u8] = b"pqmax test passphrase delta 00004";

fn pw(p: &[u8]) -> RecipientSpec<'_> {
    RecipientSpec::Passphrase {
        passphrase: p,
        iterations: PBKDF2_MIN_ITERATIONS,
    }
}

/// At most 4 password stanzas per file (FORMAT.md §3.3, §10 choice 7; Director 2026-12-14).
#[test]
fn password_stanza_limit() {
    let data = content(1000, 11);
    let m = meta("pw4.bin", data.len());
    let four = EncryptRequest {
        recipients: vec![pw(PASS_A), pw(PASS_B), pw(PASS_C), pw(PASS_D)],
        signer: None,
        secret_key_file: false,
    };
    let file = encrypt_mem(&four, &m, &data);
    let h = header_len(&file);
    assert_eq!(h, 82 + 4 * (5 + 116) + 48);

    // Exactly 4: the passphrase of the 4th stanza opens the file (every stanza is tried).
    let bench = Bench::new("pwlimit");
    fs::write(&bench.input, &file).unwrap();
    let t0 = Instant::now();
    let (path, _) = payload::decrypt_file(
        &bench.input,
        &Destination::Dir(bench.out.clone()),
        &Identity::Passphrase(PASS_D),
        None,
    )
    .unwrap();
    let el4 = t0.elapsed();
    assert_eq!(fs::read(&path).unwrap(), data);
    fs::remove_file(&path).unwrap();
    println!(
        "TAMPER | 4 password stanzas, passphrase matches the 4th | decrypts in {:.2} s (measured, 4 PBKDF2 runs at 600,000) | ok",
        el4.as_secs_f64()
    );

    // 5 password stanzas, crafted by duplicating stanza 0 and raising the count.
    let mut five = file[..82].to_vec();
    five[80..82].copy_from_slice(&5u16.to_be_bytes());
    five.extend_from_slice(&file[82..82 + 121]);
    five.extend_from_slice(&file[82..]);
    let t0 = Instant::now();
    let e = bench.refuse(
        &five,
        &Identity::Passphrase(PASS_A),
        None,
        false,
        "5 password stanzas",
    );
    let el5 = t0.elapsed();
    assert!(
        matches!(e, Error::KdfParams(_)),
        "expected KdfParams, got {e}"
    );
    assert!(
        e.to_string().contains("header: 5 password stanzas (max 4)"),
        "{e}"
    );
    // One PBKDF2 run at the floor takes ~0.3 s here; refusal far below that proves no derivation ran.
    assert!(
        el5 < Duration::from_millis(100),
        "refused after {el5:?}; must be before any derivation"
    );
    println!(
        "TAMPER | 5 password stanzas | refused before any derivation in {:.1} ms (measured, incl. file I/O) | \"{e}\" | no output file, no temp file (checked on disk after each case)",
        el5.as_secs_f64() * 1e3
    );

    // Encrypting to 5 passphrases is refused, with nothing written.
    let req5 = EncryptRequest {
        recipients: vec![pw(PASS_A), pw(PASS_B), pw(PASS_C), pw(PASS_D), pw(PASS_A)],
        signer: None,
        secret_key_file: false,
    };
    let mut out = Vec::new();
    let r = payload::encrypt_stream(&req5, &m, &mut &data[..], &mut out);
    assert!(
        matches!(r, Err(Error::KdfParams(_))),
        "encrypt to 5 passphrases must be refused"
    );
    assert!(out.is_empty(), "nothing written");
    println!("TAMPER | encrypt to 5 passphrases | refused, nothing written | ok");
}
