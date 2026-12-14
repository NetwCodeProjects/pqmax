//! Tamper suite for Max v1 files (SPEC §9.3; FORMAT.md §12–§16).
//!
//! Every case goes through `max::decrypt_file` (the CLI's path) into an output
//! folder of its own. Every case must be refused, and afterwards the output
//! folder must be empty and the input folder must hold only the tampered input:
//! no output file and no `.pqmax-tmp-*` file, checked on disk after each case
//! and stated on every output line (owner constraint, M3).
//!
//! Argon2id runs one derivation at a time: the password-file cases run in one
//! thread, and the evidence run uses `--test-threads=1` at below-normal priority.
//! The public-key and signed-file flips use 8 threads (owner, msg 277) with
//! in-memory test keys, so no Argon2id runs inside the parallel section.
//!
//! Single-bit flips follow the owner's per-field rule (2026-12-14, via the
//! Conductor; it replaces the msg 280 regions): every bit of each structural
//! field, 4 flips (first byte, last byte, 2 seeded) in every other field. The
//! Max flip run is per-field, not exhaustive. HQC's ciphertext is a field like
//! the others (HQC accepted as an uncredited extra layer, owner msg 274).
//!
//! Output lines start with `TAMPER-MAX`.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use aws_lc_rs::aead;
use pqmax_core::max::{
    self, MaxEncryptRequest, MaxIdentity, MaxPublic, MaxRecipient, MaxSecret, PasswordFactors,
    PasswordParams, YubiKeyTestDouble,
};
use pqmax_core::payload::{self, Destination, Metadata};
use pqmax_core::{CHUNK_CT_SIZE, Error};

// Test secrets (tests only).
const PASS_A: &[u8] = b"pqmax max test passphrase alpha 01";
const PASS_B: &[u8] = b"pqmax max test passphrase bravo 02";
const KEYFILE_A: &[u8] = b"pqmax max test key file A: any bytes will do, kept secret";
const KEYFILE_B: &[u8] = b"pqmax max test key file B: a different file";
const YUBI_A: &[u8] = b"pqmax test double HMAC secret 20";
const YUBI_B: &[u8] = b"pqmax test double HMAC secret 21";

/// flip_bits_pub threads (owner direction, msg 277: 8 for the P and S parts).
const THREADS: usize = 8;
const DISK: &str = "no output file, no temp file (checked on disk after each case)";

/// Byte offsets of a one-stanza Max header (FORMAT.md §13).
const ST: usize = 98;
const PUB_BODY: usize = ST + 5;
const PW_SALT: usize = ST + 5;
const PW_M: usize = PW_SALT + 32;
const PW_T: usize = PW_M + 4;
const PW_P: usize = PW_T + 4;
const PW_ITER: usize = PW_P + 4;
const PW_FACTORS: usize = PW_ITER + 4;
const PW_XNONCE: usize = PW_FACTORS + 1;
const PW_WRAPPED: usize = PW_XNONCE + 24;
const PW_END: usize = PW_WRAPPED + 96;

fn scratch(name: &str) -> PathBuf {
    let mut r = [0u8; 6];
    pqmax_core::random_fill(&mut r).unwrap();
    let d =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("maxt-{name}-{}", pqmax_core::hex(&r)));
    fs::create_dir_all(&d).unwrap();
    d
}

fn entries(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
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

fn pub_req<'a>(to: &'a MaxPublic, signer: Option<&'a MaxSecret>) -> MaxEncryptRequest<'a> {
    MaxEncryptRequest {
        recipients: vec![MaxRecipient::Public(to)],
        signer,
        secret_key_file: false,
    }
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

fn pw_req<'a>(f: PasswordFactors<'a>) -> MaxEncryptRequest<'a> {
    MaxEncryptRequest {
        recipients: vec![MaxRecipient::Password {
            factors: f,
            params: PasswordParams::FLOOR,
        }],
        signer: None,
        secret_key_file: false,
    }
}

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

fn header_len(file: &[u8]) -> usize {
    max::parse_header(&mut &file[..]).unwrap().raw.len()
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

    /// Writes `bytes`, decrypts with the Max path, and checks the refusal on disk.
    fn refuse(
        &self,
        bytes: &[u8],
        id: &MaxIdentity<'_>,
        signer: Option<&MaxPublic>,
        to_file: bool,
        what: &str,
    ) -> Error {
        fs::write(&self.input, bytes).unwrap();
        let dest = if to_file {
            Destination::File(self.out.join("named.bin"))
        } else {
            Destination::Dir(self.out.clone())
        };
        let e = match max::decrypt_file(&self.input, &dest, id, signer) {
            Ok((p, _)) => panic!(
                "{what}: tampered file was accepted and written to {}",
                p.display()
            ),
            Err(e) => e,
        };
        self.check_disk(what, &e);
        if let MaxIdentity::Password(f) = id {
            let msg = format!("{e} {e:?}");
            assert!(
                !msg.contains(std::str::from_utf8(f.passphrase).unwrap()),
                "{what}: error text contains the passphrase"
            );
        }
        e
    }

    fn check_disk(&self, what: &str, e: &Error) {
        let left = entries(&self.out);
        assert!(
            left.is_empty(),
            "{what}: refused with {e} but left {left:?} in the output folder"
        );
        assert_eq!(
            entries(&self.dir),
            ["in.pqx", "out"],
            "{what}: stray files in the input folder"
        );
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

impl Flips {
    fn add(&mut self, regions: &[Region], bit: usize, e: &Error, el: Duration) {
        let r = regions
            .iter()
            .position(|r| bit / 8 >= r.0 && bit / 8 < r.1)
            .expect("every byte is in a region");
        *self.tally.entry((r, class(e))).or_default() += 1;
        self.cases += 1;
        if el > self.max {
            self.max = el;
            self.max_bit = bit;
        }
    }
    fn merge(parts: Vec<Flips>) -> Flips {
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
}

/// Flips each bit in `bits` (one case per bit) for a public-key identity, in `THREADS` threads.
fn flip_bits_pub(
    name: &str,
    file: &[u8],
    bits: &[usize],
    regions: &[Region],
    me: &MaxSecret,
    signer: Option<&MaxPublic>,
) -> Flips {
    let parts: Vec<Flips> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..THREADS)
            .map(|t| {
                std::thread::Builder::new()
                    .stack_size(16 << 20)
                    .spawn_scoped(s, move || {
                        let bench = Bench::new(&format!("{name}-{t}"));
                        let id = MaxIdentity::Secret(me);
                        let mut f = Flips::default();
                        let mut buf = file.to_vec();
                        for &bit in bits.iter().skip(t).step_by(THREADS) {
                            buf[bit / 8] ^= 1 << (bit % 8);
                            let t0 = Instant::now();
                            let e = bench.refuse(
                                &buf,
                                &id,
                                signer,
                                false,
                                &format!("{name} bit {bit}"),
                            );
                            let el = t0.elapsed();
                            buf[bit / 8] ^= 1 << (bit % 8);
                            f.add(regions, bit, &e, el);
                        }
                        f
                    })
                    .unwrap()
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    Flips::merge(parts)
}

/// Splits a file into (header, chunk ciphertexts, rest after the chunks).
fn split(file: &[u8], signed: bool) -> (&[u8], Vec<&[u8]>, &[u8]) {
    let h = header_len(file);
    let (n, last) = max::layout(h as u64, file.len() as u64, signed).unwrap();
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

// ---------------------------------------------------------------------------
// Per-field flip plan (owner via the Conductor, 2026-12-14; replaces the
// msg 280 regions). Every bit of each numeric, length, count, type, version,
// flag and factor field ("structural"); in every other field ("bulk": salt,
// nonce, KEM ciphertext, EC point, wrapped key, signature, tag, MAC, chunk)
// 1 bit in its first byte, 1 in its last byte and 2 at positions drawn from
// the fixed seed below. Not exhaustive.

/// Fixed seed of the bulk-field positions (SplitMix64), recorded in the evidence.
const FLIP_SEED: u64 = 0x5051_4D41_5833_4346; // "PQMAX3CF"

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Structural,
    Bulk,
}

#[derive(Clone, Copy, Debug)]
struct Field {
    start: usize,
    end: usize,
    name: &'static str,
    kind: Kind,
}

fn splitmix(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// Bits to flip for each field, in field order, from FLIP_SEED.
fn plan(fields: &[Field]) -> Vec<Vec<usize>> {
    let mut rng = FLIP_SEED;
    fields
        .iter()
        .map(|f| match f.kind {
            Kind::Structural => (f.start * 8..f.end * 8).collect(),
            Kind::Bulk => {
                let first = f.start * 8 + (splitmix(&mut rng) % 8) as usize;
                let last = (f.end - 1) * 8 + (splitmix(&mut rng) % 8) as usize;
                let mut v = vec![first, last];
                while v.len() < 4 {
                    let b = f.start * 8
                        + (splitmix(&mut rng) % ((f.end - f.start) * 8) as u64) as usize;
                    if !v.contains(&b) {
                        v.push(b);
                    }
                }
                v
            }
        })
        .collect()
}

fn structural(start: usize, end: usize, name: &'static str) -> Field {
    Field {
        start,
        end,
        name,
        kind: Kind::Structural,
    }
}
fn bulk(start: usize, end: usize, name: &'static str) -> Field {
    Field {
        start,
        end,
        name,
        kind: Kind::Bulk,
    }
}

/// Header prefix shared by every Max file (FORMAT.md §13).
fn prefix_fields() -> Vec<Field> {
    vec![
        structural(0, 8, "magic"),
        structural(8, 10, "version"),
        structural(10, 11, "profile"),
        structural(11, 12, "flags"),
        bulk(12, 44, "file salt"),
        bulk(44, 76, "payload salt"),
        bulk(76, 92, "file nonce"),
        structural(92, 96, "chunk size"),
        structural(96, 98, "stanza count"),
        structural(98, 99, "stanza type"),
        structural(99, 103, "stanza length"),
    ]
}

/// Header MACs, chunks, file tag and (signed) the signature block's fields.
fn tail_fields(file: &[u8], signed: bool) -> Vec<Field> {
    let h = header_len(file);
    let (n, last) = max::layout(h as u64, file.len() as u64, signed).unwrap();
    const CHUNK_NAMES: [&str; 4] = ["chunk 0", "chunk 1", "chunk 2", "chunk 3"];
    let mut v = vec![
        bulk(h - 128, h - 64, "header HMAC-SHA-512"),
        bulk(h - 64, h, "header KMAC256"),
    ];
    let mut at = h;
    for (i, name) in CHUNK_NAMES.iter().enumerate().take(n as usize) {
        let len = if i == n as usize - 1 {
            last
        } else {
            CHUNK_CT_SIZE
        };
        v.push(bulk(at, at + len, name));
        at += len;
    }
    v.push(bulk(at, at + 64, "file tag (KMAC256)"));
    at += 64;
    if signed {
        let a = at + 64;
        let b = a + pqmax_core::keys::MLDSA87_SIG_LEN;
        let c = b + pqmax_core::pqc::SLH_SIG_LEN;
        let d = c + 132;
        v.extend([
            bulk(at, a, "signature block: sealed signer fingerprint"),
            bulk(a, b, "signature block: sealed ML-DSA-87 signature"),
            bulk(b, c, "signature block: sealed SLH-DSA-SHAKE-256s signature"),
            bulk(c, d, "signature block: sealed ECDSA P-521 signature"),
            bulk(d, d + 16, "signature block: AES-256-GCM tag"),
        ]);
    }
    v
}

/// Field map of a one-stanza Max public-key file (signed or not).
fn pub_fields(file: &[u8], signed: bool) -> Vec<Field> {
    use pqmax_core::format::MLKEM1024_CT_LEN as K;
    use pqmax_core::pqc::{FRODO_CT_LEN as F, HQC_CT_LEN as H, MCE_CT_LEN as M};
    let a = PUB_BODY + K;
    let b = a + F;
    let c = b + M;
    let d = c + H;
    let e = d + 133;
    let x = e + 24;
    let w = x + 96;
    assert_eq!(
        w + 128,
        header_len(file),
        "one Max public-key stanza: header is 38,377 bytes (FORMAT.md §13)"
    );
    let mut v = prefix_fields();
    v.extend([
        bulk(PUB_BODY, a, "ML-KEM-1024 ciphertext"),
        bulk(a, b, "FrodoKEM-1344 ciphertext"),
        bulk(b, c, "Classic McEliece ciphertext"),
        bulk(c, d, "HQC-256 ciphertext"),
        bulk(d, e, "ECDH P-521 ephemeral point"),
        bulk(e, x, "XChaCha20-Poly1305 nonce"),
        bulk(x, w, "wrapped file key"),
    ]);
    v.extend(tail_fields(file, signed));
    v
}

/// Field map of a one-stanza Max password file (FORMAT.md §14.2).
fn pw_fields(file: &[u8]) -> Vec<Field> {
    assert_eq!(header_len(file), PW_END + 128);
    let mut v = prefix_fields();
    v.extend([
        bulk(PW_SALT, PW_M, "stanza salt"),
        structural(PW_M, PW_T, "Argon2id memory"),
        structural(PW_T, PW_P, "Argon2id passes"),
        structural(PW_P, PW_ITER, "Argon2id lanes"),
        structural(PW_ITER, PW_FACTORS, "PBKDF2 iterations"),
        structural(PW_FACTORS, PW_XNONCE, "factors"),
        bulk(PW_XNONCE, PW_WRAPPED, "XChaCha20-Poly1305 nonce"),
        bulk(PW_WRAPPED, PW_END, "wrapped file key"),
    ]);
    v.extend(tail_fields(file, false));
    v
}

/// Fields tile the file: contiguous from 0 to its end, no gap, no overlap,
/// and each field gets exactly the flips the rule requires.
fn check_tiling(fields: &[Field], len: usize, what: &str) -> Vec<Vec<usize>> {
    let mut at = 0;
    for f in fields {
        assert_eq!(f.start, at, "{what}: gap or overlap before {}", f.name);
        assert!(f.end > f.start, "{what}: empty field {}", f.name);
        at = f.end;
    }
    assert_eq!(at, len, "{what}: fields end at {at}, file is {len} bytes");
    let p = plan(fields);
    for (f, bits) in fields.iter().zip(&p) {
        assert!(
            bits.iter().all(|&b| b / 8 >= f.start && b / 8 < f.end),
            "{what}: {} flips outside the field",
            f.name
        );
        let mut u = bits.clone();
        u.sort();
        u.dedup();
        assert_eq!(u.len(), bits.len(), "{what}: {} repeats a flip", f.name);
        match f.kind {
            Kind::Structural => assert_eq!(
                bits.len(),
                (f.end - f.start) * 8,
                "{what}: {} every bit",
                f.name
            ),
            Kind::Bulk => {
                assert_eq!(bits.len(), 4, "{what}: {} 4 flips", f.name);
                assert_eq!(bits[0] / 8, f.start, "{what}: {} first byte", f.name);
                assert_eq!(bits[1] / 8, f.end - 1, "{what}: {} last byte", f.name);
            }
        }
    }
    p
}

fn print_plan(what: &str, fields: &[Field], p: &[Vec<usize>]) -> usize {
    let mut total = 0;
    for (f, bits) in fields.iter().zip(p) {
        let k = match f.kind {
            Kind::Structural => "every bit",
            Kind::Bulk => "first byte + last byte + 2 seeded",
        };
        println!(
            "FLIP-PLAN | {what} | bytes {}..{} {} | {k} | {} flips | bits {:?}",
            f.start,
            f.end,
            f.name,
            bits.len(),
            if bits.len() <= 4 {
                bits.clone()
            } else {
                vec![]
            }
        );
        total += bits.len();
    }
    println!(
        "FLIP-PLAN | {what} | {} fields | {total} flips in total | seed {FLIP_SEED:#018x}",
        fields.len()
    );
    total
}

/// The field maps tile each Max file and give every field its required flips.
#[test]
fn field_map_tiles_every_file() {
    let k = MaxSecret::generate(false).unwrap();
    let s = MaxSecret::generate(true).unwrap();
    let pubf = enc(
        &pub_req(&k.public, None),
        &meta("small.bin", 100),
        &content(100, 1),
    );
    let sigf = enc(
        &pub_req(&k.public, Some(&s)),
        &meta("signed.bin", 100),
        &content(100, 2),
    );
    let pwf = enc(
        &pw_req(pw(PASS_A, Some(KEYFILE_A), None)),
        &meta("pw.bin", 100),
        &content(100, 3),
    );
    let mut n = 0;
    for (what, file, fields) in [
        ("public-key file", &pubf, pub_fields(&pubf, false)),
        ("signed file", &sigf, pub_fields(&sigf, true)),
        ("password file", &pwf, pw_fields(&pwf)),
    ] {
        let p = check_tiling(&fields, file.len(), what);
        n += print_plan(&format!("{what} ({} bytes)", file.len()), &fields, &p);
    }
    println!(
        "TAMPER-MAX | per-field flip plan | 3 files tiled with no gap or overlap; every field has its required flips; {n} flips in total | ok"
    );
}

/// Peak working set of this test process (Windows), for the part header.
fn peak_working_set_mib() -> String {
    let pid = std::process::id();
    std::process::Command::new("powershell")
        .args([
            "-NoProfile",
            "-Command",
            &format!("(Get-Process -Id {pid}).PeakWorkingSet64"),
        ])
        .output()
        .ok()
        .and_then(|o| {
            String::from_utf8_lossy(&o.stdout)
                .trim()
                .parse::<f64>()
                .ok()
        })
        .map(|b| format!("{:.0} MiB", b / 1_048_576.0))
        .unwrap_or_else(|| "not available".into())
}

fn print_field_results(what: &str, fields: &[Field], f: &Flips) {
    for (i, fd) in fields.iter().enumerate() {
        let classes: Vec<String> = f
            .tally
            .iter()
            .filter(|((ri, _), _)| *ri == i)
            .map(|((_, c), n)| format!("{c} {n}"))
            .collect();
        let n: u64 = f
            .tally
            .iter()
            .filter(|((ri, _), _)| *ri == i)
            .map(|(_, n)| *n)
            .sum();
        println!(
            "TAMPER-MAX | {what} | bytes {}..{} {} | {n} flips refused | {}",
            fd.start,
            fd.end,
            fd.name,
            classes.join(", ")
        );
    }
}

fn regions_of(fields: &[Field]) -> Vec<Region> {
    fields.iter().map(|f| (f.start, f.end, f.name)).collect()
}

/// Per-field flips of a small Max public-key file (part P), 8 threads.
#[test]
fn per_field_flips_max_public_key_file() {
    // In-memory test key: no Argon2id runs here, inside or outside the threads.
    let k = MaxSecret::generate(false).unwrap();
    let file = enc(
        &pub_req(&k.public, None),
        &meta("small.bin", 100),
        &content(100, 1),
    );
    let fields = pub_fields(&file, false);
    let bits: Vec<usize> = check_tiling(&fields, file.len(), "public-key file").concat();
    println!(
        "TAMPER-MAX | part P | test process PID {} | {THREADS} threads | key: in-memory test key generated before the threads start, no Argon2id derivation in this part",
        std::process::id()
    );
    let t0 = Instant::now();
    let f = flip_bits_pub("pf-pub", &file, &bits, &regions_of(&fields), &k, None);
    assert_eq!(f.cases, bits.len() as u64);
    print_field_results("Max public-key file, per-field flips", &fields, &f);
    println!(
        "TAMPER-MAX | Max public-key file ({} bytes, 100-byte content) | {} per-field single-bit flips (not exhaustive; seed {FLIP_SEED:#018x}) | {} refused, 0 accepted | {DISK} | {:.1} s on {THREADS} threads (measured) | slowest case {:.0} ms | peak working set {}",
        file.len(),
        f.cases,
        f.cases,
        t0.elapsed().as_secs_f64(),
        f.max.as_secs_f64() * 1e3,
        peak_working_set_mib()
    );
}

/// Per-field flips of a small signed Max file (part S), 8 threads.
#[test]
fn per_field_flips_max_signed_file() {
    let k = MaxSecret::generate(false).unwrap();
    let s = MaxSecret::generate(true).unwrap();
    let file = enc(
        &pub_req(&k.public, Some(&s)),
        &meta("signed.bin", 100),
        &content(100, 2),
    );
    let fields = pub_fields(&file, true);
    let bits: Vec<usize> = check_tiling(&fields, file.len(), "signed file").concat();
    println!(
        "TAMPER-MAX | part S | test process PID {} | {THREADS} threads | keys: in-memory test keys generated before the threads start, no Argon2id derivation in this part",
        std::process::id()
    );
    let t0 = Instant::now();
    let f = flip_bits_pub(
        "pf-sig",
        &file,
        &bits,
        &regions_of(&fields),
        &k,
        Some(&s.public),
    );
    assert_eq!(f.cases, bits.len() as u64);
    print_field_results("signed Max file, per-field flips", &fields, &f);
    println!(
        "TAMPER-MAX | signed Max file ({} bytes) | {} per-field single-bit flips, signature-block fields included (not exhaustive; seed {FLIP_SEED:#018x}) | {} refused, 0 accepted | {DISK} | {:.1} s on {THREADS} threads (measured) | slowest case {:.0} ms | peak working set {}",
        file.len(),
        f.cases,
        f.cases,
        t0.elapsed().as_secs_f64(),
        f.max.as_secs_f64() * 1e3,
        peak_working_set_mib()
    );
}

/// Per-field flips of a small Max password file (part W). One thread: a case
/// that passes the parser runs one Argon2id derivation (≥ 2 GiB) at a time.
#[test]
fn per_field_flips_max_password_file() {
    let file = enc(
        &pw_req(pw(PASS_A, Some(KEYFILE_A), None)),
        &meta("pw.bin", 100),
        &content(100, 3),
    );
    let fields = pw_fields(&file);
    let regions = regions_of(&fields);
    let bits: Vec<usize> = check_tiling(&fields, file.len(), "password file").concat();
    println!(
        "TAMPER-MAX | part W | test process PID {} | 1 thread, one Argon2id 2 GiB derivation at a time",
        std::process::id()
    );
    let bench = Bench::new("pf-pw");
    let id = MaxIdentity::Password(pw(PASS_A, Some(KEYFILE_A), None));
    let mut f = Flips::default();
    let mut derivations = 0u64;
    let mut buf = file.clone();
    let t0 = Instant::now();
    for &bit in &bits {
        buf[bit / 8] ^= 1 << (bit % 8);
        let c0 = Instant::now();
        let e = bench.refuse(&buf, &id, None, false, &format!("password file bit {bit}"));
        let el = c0.elapsed();
        buf[bit / 8] ^= 1 << (bit % 8);
        // A case that took more than 1 s ran the KDF (parser refusals take milliseconds).
        if el > Duration::from_secs(1) {
            derivations += 1;
        }
        f.add(&regions, bit, &e, el);
    }
    assert_eq!(f.cases, bits.len() as u64);
    print_field_results("Max password file, per-field flips", &fields, &f);
    let mut worst = file.clone();
    worst[f.max_bit / 8] ^= 1 << (f.max_bit % 8);
    let wh = max::parse_header(&mut &worst[..]);
    println!(
        "TAMPER-MAX | Max password file ({} bytes; passphrase + key file at the Argon2id floor) | {} per-field single-bit flips (not exhaustive; seed {FLIP_SEED:#018x}), one thread | {} refused, 0 accepted | {DISK} | {:.0} s (measured); {derivations} cases ran the KDF | slowest case {:.1} s at bit {} ({}) | peak working set {}",
        file.len(),
        f.cases,
        f.cases,
        t0.elapsed().as_secs_f64(),
        f.max.as_secs_f64(),
        f.max_bit,
        match wh.ok().and_then(|h| h.stanzas.into_iter().next()) {
            Some(max::MaxStanza::Password { params, .. }) => format!(
                "stored m={} KiB t={} p={} iterations={}",
                params.m_kib, params.t, params.p, params.pbkdf2_iterations
            ),
            _ => "header refused at parse".into(),
        },
        peak_working_set_mib()
    );
}

/// Re-seals the signature block with one signature replaced, so only the
/// signature check itself can refuse it: each of the three must verify.
#[test]
fn each_of_the_three_signatures_must_verify() {
    let k = MaxSecret::generate(false).unwrap();
    let s = MaxSecret::generate(true).unwrap();
    let s2 = MaxSecret::generate(true).unwrap();
    let data = content(1000, 12);
    let file = enc(&pub_req(&k.public, Some(&s)), &meta("s.bin", 1000), &data);
    let header = max::parse_header(&mut &file[..]).unwrap();
    let (_, keys) = max::recover_file_key(&header, &MaxIdentity::Secret(&k)).unwrap();
    let hh = header.hash();
    let sig_at = file.len() - max::SIG_BLOCK_LEN;
    let key = || {
        aead::LessSafeKey::new(
            aead::UnboundKey::new(&aead::AES_256_GCM, &keys.sig_block[..]).unwrap(),
        )
    };
    let mut block = file[sig_at..].to_vec();
    let plain = key()
        .open_in_place(
            aead::Nonce::assume_unique_for_key([0u8; 12]),
            aead::Aad::from(&hh[..]),
            &mut block,
        )
        .unwrap()
        .to_vec();
    // Signatures by another signing key over the same message.
    let tag = &file[sig_at - 64..sig_at];
    let (ml2, slh2, ec2) = max::sign_message(&s2, &max::sig_message(&hh, tag)).unwrap();
    let a = 64 + pqmax_core::keys::MLDSA87_SIG_LEN;
    let b = a + pqmax_core::pqc::SLH_SIG_LEN;
    let reseal = |p: &[u8]| {
        let mut v = p.to_vec();
        key()
            .seal_in_place_append_tag(
                aead::Nonce::assume_unique_for_key([0u8; 12]),
                aead::Aad::from(&hh[..]),
                &mut v,
            )
            .unwrap();
        join(&[&file[..sig_at], &v])
    };
    // Control: re-sealing the unchanged block is accepted.
    let mut out = Vec::new();
    max::decrypt_stream(
        &mut &reseal(&plain)[..],
        file.len() as u64,
        &MaxIdentity::Secret(&k),
        Some(&s.public),
        false,
        &mut out,
    )
    .unwrap();
    assert_eq!(out, data);
    let mut cases: Vec<(&str, Vec<u8>, &str)> = Vec::new();
    let mut p = plain.clone();
    p[64..a].copy_from_slice(&ml2);
    cases.push((
        "ML-DSA-87 signature by another key",
        reseal(&p),
        "ML-DSA-87 FAILED",
    ));
    let mut p = plain.clone();
    p[a..b].copy_from_slice(&slh2);
    cases.push((
        "SLH-DSA-SHAKE-256s signature by another key",
        reseal(&p),
        "SLH-DSA-SHAKE-256s FAILED",
    ));
    let mut p = plain.clone();
    p[b..].copy_from_slice(&ec2);
    cases.push((
        "ECDSA P-521 signature by another key",
        reseal(&p),
        "ECDSA P-521 FAILED",
    ));
    let mut p = plain.clone();
    p[a + 5] ^= 0x10;
    cases.push((
        "one bit of the SLH-DSA signature",
        reseal(&p),
        "SLH-DSA-SHAKE-256s FAILED",
    ));
    let mut p = plain.clone();
    p[64..a].copy_from_slice(&ml2);
    p[a..b].copy_from_slice(&slh2);
    p[b..].copy_from_slice(&ec2);
    cases.push((
        "all three by another key, fingerprint kept",
        reseal(&p),
        "ML-DSA-87 FAILED, SLH-DSA-SHAKE-256s FAILED, ECDSA P-521 FAILED",
    ));
    let bench = Bench::new("three-sigs");
    for (what, bytes, want) in &cases {
        let e = bench.refuse(
            bytes,
            &MaxIdentity::Secret(&k),
            Some(&s.public),
            false,
            what,
        );
        assert!(
            matches!(e, Error::Signature(_)) && e.to_string().contains(want),
            "{what}: {e}"
        );
        println!("TAMPER-MAX | re-sealed signature block: {what} | refused: \"{e}\" | {DISK}");
    }
}

#[test]
fn truncation_at_every_chunk_boundary_and_mid_chunk() {
    let k = MaxSecret::generate(false).unwrap();
    let s = MaxSecret::generate(true).unwrap();
    let data = content(3 * 65_536, 4);
    for signed in [false, true] {
        let file = enc(
            &pub_req(&k.public, if signed { Some(&s) } else { None }),
            &meta("big.bin", data.len()),
            &data,
        );
        let total = file.len();
        let h = header_len(&file);
        let (_, chunks, _) = split(&file, signed);
        let mut cuts = vec![
            0,
            1,
            7,
            8,
            12,
            97,
            98,
            103,
            1000,
            20_000,
            h - 128,
            h - 64,
            h - 1,
            h,
        ];
        for (i, c) in chunks.iter().enumerate() {
            let b = h + i * CHUNK_CT_SIZE;
            cuts.extend([b, b + 1, b + 16, b + c.len() / 2, b + c.len() - 1]);
        }
        let tag_end = h + chunks.iter().map(|c| c.len()).sum::<usize>() + max::FILE_TAG_LEN;
        cuts.extend([tag_end - max::FILE_TAG_LEN, tag_end - 32, tag_end - 1]);
        if signed {
            cuts.extend([
                tag_end,
                tag_end + 1,
                tag_end + max::SIG_BLOCK_LEN / 2,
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
                &MaxIdentity::Secret(&k),
                if signed { Some(&s.public) } else { None },
                n % 2 == 1,
                &format!("truncate to {c}"),
            );
            *tally.entry(class(&e)).or_default() += 1;
        }
        println!(
            "TAMPER-MAX | truncation ({}, {} chunks, {total} bytes) | {} cut points (every chunk boundary, mid-chunk, header, tag{}) | all refused: {tally:?} | {DISK}",
            if signed { "signed" } else { "unsigned" },
            chunks.len(),
            cuts.len(),
            if signed { ", signature block" } else { "" }
        );
    }
}

#[test]
fn chunks_dropped_duplicated_reordered_spliced() {
    let k = MaxSecret::generate(false).unwrap();
    let data = content(3 * 65_536, 5);
    let m = meta("big.bin", data.len());
    let a = enc(&pub_req(&k.public, None), &m, &data);
    let b = enc(&pub_req(&k.public, None), &m, &data);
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
        let e = bench.refuse(bytes, &MaxIdentity::Secret(&k), None, false, what);
        *tally.entry(class(&e)).or_default() += 1;
    }
    println!(
        "TAMPER-MAX | chunks dropped, duplicated, swapped, reordered, spliced from another file | {} cases | all refused: {tally:?} | {DISK}",
        cases.len()
    );
}

#[test]
fn cross_file_swaps_including_max_against_standard() {
    let k1 = MaxSecret::generate(false).unwrap();
    let k2 = MaxSecret::generate(false).unwrap();
    let s = MaxSecret::generate(true).unwrap();
    let data = content(70_000, 6);
    let m = meta("f.bin", data.len());
    let a = enc(&pub_req(&k1.public, None), &m, &data);
    let b = enc(&pub_req(&k1.public, None), &m, &data);
    let ha = header_len(&a);
    let hb = header_len(&b);
    let stz = 5 + max::PUBKEY_STANZA_LEN;
    let mut cases: Vec<(String, Vec<u8>, Option<&MaxPublic>)> = vec![
        (
            "header of file A with the body of file B (same key)".into(),
            join(&[&a[..ha], &b[hb..]]),
            None,
        ),
        (
            "file tag of file B on file A".into(),
            join(&[&a[..a.len() - 64], &b[b.len() - 64..]]),
            None,
        ),
        (
            "file nonce of file B in file A".into(),
            join(&[&a[..76], &b[76..92], &a[92..]]),
            None,
        ),
    ];
    let mut t = a.clone();
    t[ST..ST + stz].copy_from_slice(&b[ST..ST + stz]);
    cases.push((
        "public-key stanza of file B in the header of file A".into(),
        t,
        None,
    ));
    let two = MaxEncryptRequest {
        recipients: vec![
            MaxRecipient::Public(&k1.public),
            MaxRecipient::Public(&k2.public),
        ],
        signer: None,
        secret_key_file: false,
    };
    let c = enc(&two, &m, &data);
    let mut sw = c.clone();
    sw[ST..ST + stz].copy_from_slice(&c[ST + stz..ST + 2 * stz]);
    sw[ST + stz..ST + 2 * stz].copy_from_slice(&c[ST..ST + stz]);
    cases.push((
        "two public-key stanzas in swapped order".into(),
        sw.clone(),
        None,
    ));
    let sa = enc(&pub_req(&k1.public, Some(&s)), &m, &data);
    let sb = enc(&pub_req(&k1.public, Some(&s)), &m, &data);
    cases.push((
        "signature block of another file by the same signer".into(),
        join(&[
            &sa[..sa.len() - max::SIG_BLOCK_LEN],
            &sb[sb.len() - max::SIG_BLOCK_LEN..],
        ]),
        Some(&s.public),
    ));
    cases.push((
        "signature block removed, signed flag kept".into(),
        sa[..sa.len() - max::SIG_BLOCK_LEN].to_vec(),
        Some(&s.public),
    ));
    let mut unflag = sa[..sa.len() - max::SIG_BLOCK_LEN].to_vec();
    unflag[11] &= !0x01;
    cases.push((
        "signature block removed and signed flag cleared".into(),
        unflag,
        None,
    ));

    // Max against Standard.
    let std_key =
        pqmax_core::keys::SecretBundle::generate(pqmax_core::Profile::Standard, false).unwrap();
    let std_req = payload::EncryptRequest {
        recipients: vec![payload::RecipientSpec::Public(&std_key.public)],
        signer: None,
        secret_key_file: false,
    };
    let mut sf = Vec::new();
    payload::encrypt_stream(&std_req, &m, &mut &data[..], &mut sf).unwrap();
    let hs = pqmax_core::format::parse_header(&mut &sf[..])
        .unwrap()
        .raw
        .len();
    cases.push((
        "Standard file given to the Max decryptor".into(),
        sf.clone(),
        None,
    ));
    cases.push((
        "Standard header with a Max body".into(),
        join(&[&sf[..hs], &a[ha..]]),
        None,
    ));
    cases.push((
        "Max header with a Standard body".into(),
        join(&[&a[..ha], &sf[hs..]]),
        None,
    ));
    let mut relabel = sf.clone();
    relabel[10] = 2;
    cases.push((
        "Standard file with its profile byte set to Max".into(),
        relabel,
        None,
    ));
    let mut std_stanza = a.clone();
    std_stanza[ST] = 0x01;
    cases.push((
        "Standard stanza type inside a Max header".into(),
        std_stanza,
        None,
    ));

    let bench = Bench::new("swaps");
    let mut tally: BTreeMap<&str, u64> = BTreeMap::new();
    for (what, bytes, signer) in &cases {
        let e = bench.refuse(bytes, &MaxIdentity::Secret(&k1), *signer, false, what);
        *tally.entry(class(&e)).or_default() += 1;
    }
    let e = bench.refuse(
        &sw,
        &MaxIdentity::Secret(&k2),
        None,
        false,
        "swapped stanzas opened by the second recipient",
    );
    *tally.entry(class(&e)).or_default() += 1;

    // A Max file given to the Standard decryptor.
    fs::write(&bench.input, &a).unwrap();
    let e = payload::decrypt_file(
        &bench.input,
        &Destination::Dir(bench.out.clone()),
        &payload::Identity::Secret(&std_key),
        None,
    )
    .unwrap_err();
    bench.check_disk("Max file to the Standard decryptor", &e);
    assert!(
        matches!(e, Error::Unsupported(_)),
        "Max file to Standard decryptor: {e}"
    );
    *tally.entry(class(&e)).or_default() += 1;

    // Password stanza transplanted between two files with the same factors:
    // it opens (same salt and factors), so only the header MACs can catch it.
    let pa = enc(&pw_req(pw(PASS_A, Some(KEYFILE_A), None)), &m, &data);
    let pb = enc(&pw_req(pw(PASS_A, Some(KEYFILE_A), None)), &m, &data);
    let mut pt = pa.clone();
    pt[ST..PW_END].copy_from_slice(&pb[ST..PW_END]);
    let e = bench.refuse(
        &pt,
        &MaxIdentity::Password(pw(PASS_A, Some(KEYFILE_A), None)),
        None,
        false,
        "password stanza of file B in file A",
    );
    assert!(
        matches!(e, Error::HeaderAuth),
        "transplanted password stanza must fail the header MACs, got {e}"
    );
    *tally.entry(class(&e)).or_default() += 1;
    println!(
        "TAMPER-MAX | headers, stanzas, nonces, file tags and signature blocks swapped between files; Max against Standard both ways | {} cases | all refused: {tally:?} | {DISK}",
        cases.len() + 3
    );
}

#[test]
fn appended_bytes() {
    let k = MaxSecret::generate(false).unwrap();
    let s = MaxSecret::generate(true).unwrap();
    let data = content(70_000, 7);
    let m = meta("f.bin", data.len());
    let plain = enc(&pub_req(&k.public, None), &m, &data);
    let signed = enc(&pub_req(&k.public, Some(&s)), &m, &data);
    let (_, ch, _) = split(&plain, false);
    let last = ch[ch.len() - 1].to_vec();
    let tails: Vec<(&str, Vec<u8>)> = vec![
        ("1 zero byte", vec![0]),
        ("16 bytes", vec![0xAA; 16]),
        ("63 bytes", vec![0x55; 63]),
        ("64 bytes (a file tag's length)", vec![0; 64]),
        ("the file tag again", plain[plain.len() - 64..].to_vec()),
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
                &MaxIdentity::Secret(&k),
                signer,
                false,
                &format!("{kind} + {what}"),
            );
            *tally.entry(class(&e)).or_default() += 1;
            n += 1;
        }
    }
    println!(
        "TAMPER-MAX | bytes appended (1, 16, 63, 64, tag, last chunk, full chunk; signed and unsigned) | {n} cases | all refused: {tally:?} | {DISK}"
    );
}

/// Stored KDF parameters below the floor and above the ceiling are refused by
/// the parser before any allocation or derivation (timed in ms).
#[test]
fn kdf_parameters_below_floor_and_above_ceiling() {
    let data = content(1000, 8);
    let file = enc(
        &pw_req(pw(PASS_A, Some(KEYFILE_A), None)),
        &meta("pw.bin", 1000),
        &data,
    );
    let bench = Bench::new("kdf");
    let id = MaxIdentity::Password(pw(PASS_A, Some(KEYFILE_A), None));
    let fields: Vec<(&str, usize, Vec<u32>, &str)> = vec![
        (
            "Argon2id memory (KiB)",
            PW_M,
            vec![
                0,
                1,
                65_536,
                max::ARGON2_MIN_M_KIB - 1,
                max::ARGON2_MAX_M_KIB + 1,
                1 << 30,
                u32::MAX,
            ],
            "memory",
        ),
        (
            "Argon2id passes",
            PW_T,
            vec![
                0,
                1,
                max::ARGON2_MIN_T - 1,
                max::ARGON2_MAX_T + 1,
                1000,
                u32::MAX,
            ],
            "passes",
        ),
        (
            "Argon2id lanes",
            PW_P,
            vec![0, 1, 3, 5, 255, u32::MAX],
            "lanes",
        ),
        (
            "PBKDF2 iterations",
            PW_ITER,
            vec![
                0,
                1,
                pqmax_core::PBKDF2_MIN_ITERATIONS - 1,
                pqmax_core::PBKDF2_MAX_ITERATIONS + 1,
                1 << 30,
                u32::MAX,
            ],
            "iterations",
        ),
    ];
    let mut n = 0;
    for (label, at, values, word) in &fields {
        for v in values {
            let mut t = file.clone();
            t[*at..*at + 4].copy_from_slice(&v.to_be_bytes());
            let t0 = Instant::now();
            let e = bench.refuse(&t, &id, None, false, &format!("{label} {v}"));
            let el = t0.elapsed();
            assert!(
                matches!(e, Error::KdfParams(_)),
                "{label} {v}: expected KdfParams, got {e}"
            );
            let msg = e.to_string();
            assert!(
                msg.contains(word) && msg.contains("stanza 0"),
                "{label} {v}: message must name the field: {msg}"
            );
            assert!(
                el < Duration::from_millis(500),
                "{label} {v}: refused after {el:?}; must be before any derivation"
            );
            println!(
                "TAMPER-MAX | stored {label} {v} | refused before any allocation or derivation in {:.1} ms (measured, incl. file I/O) | \"{msg}\" | {DISK}",
                el.as_secs_f64() * 1e3
            );
            n += 1;
        }
    }
    for fb in [0x04u8, 0x80, 0xFF] {
        let mut t = file.clone();
        t[PW_FACTORS] = fb;
        let e = bench.refuse(&t, &id, None, false, &format!("factors {fb:#04x}"));
        assert!(matches!(e, Error::Malformed(_)), "factors {fb:#04x}: {e}");
        println!(
            "TAMPER-MAX | stored factors byte {fb:#04x} (undefined bits) | refused at parse: \"{e}\" | {DISK}"
        );
        n += 1;
    }
    // Five password stanzas: refused before any derivation.
    let stanza = &file[ST..PW_END];
    let mut five = file[..ST].to_vec();
    five[96..98].copy_from_slice(&5u16.to_be_bytes());
    for _ in 0..4 {
        five.extend_from_slice(stanza);
    }
    five.extend_from_slice(&file[ST..]);
    let t0 = Instant::now();
    let e = bench.refuse(&five, &id, None, false, "5 password stanzas");
    let el = t0.elapsed();
    assert!(
        matches!(e, Error::KdfParams(_)) && e.to_string().contains("5 password stanzas (max 4)"),
        "{e}"
    );
    assert!(el < Duration::from_millis(500));
    println!(
        "TAMPER-MAX | 5 password stanzas | refused before any derivation in {:.1} ms (measured) | \"{e}\" | {DISK}",
        el.as_secs_f64() * 1e3
    );
    n += 1;
    println!(
        "TAMPER-MAX | KDF parameters below the floor / above the ceiling, undefined factors, stanza cap | {n} cases | all refused | {DISK}"
    );
}

/// (what, file, identity, signer, expected class)
type WrongCase<'a> = (
    &'a str,
    &'a Vec<u8>,
    MaxIdentity<'a>,
    Option<&'a MaxPublic>,
    &'a str,
);

#[test]
fn wrong_key_passphrase_key_file_and_yubikey_response() {
    let k = MaxSecret::generate(false).unwrap();
    let other = MaxSecret::generate(false).unwrap();
    let s = MaxSecret::generate(true).unwrap();
    let s2 = MaxSecret::generate(true).unwrap();
    let ya = YubiKeyTestDouble {
        secret: YUBI_A.to_vec(),
    };
    let yb = YubiKeyTestDouble {
        secret: YUBI_B.to_vec(),
    };
    let data = content(70_000, 9);
    let m = meta("f.bin", data.len());
    let pk = enc(&pub_req(&k.public, None), &m, &data);
    let pwk = enc(&pw_req(pw(PASS_A, Some(KEYFILE_A), None)), &m, &data);
    let pwy = enc(&pw_req(pw(PASS_A, Some(KEYFILE_A), Some(&ya))), &m, &data);
    let signed = enc(&pub_req(&k.public, Some(&s)), &m, &data);
    let cases: Vec<WrongCase<'_>> = vec![
        (
            "public-key file, wrong secret key",
            &pk,
            MaxIdentity::Secret(&other),
            None,
            "NoKey",
        ),
        (
            "public-key file, passphrase + key file",
            &pk,
            MaxIdentity::Password(pw(PASS_A, Some(KEYFILE_A), None)),
            None,
            "NoKey",
        ),
        (
            "passphrase + key file file, wrong passphrase",
            &pwk,
            MaxIdentity::Password(pw(PASS_B, Some(KEYFILE_A), None)),
            None,
            "NoKey",
        ),
        (
            "passphrase + key file file, wrong key file",
            &pwk,
            MaxIdentity::Password(pw(PASS_A, Some(KEYFILE_B), None)),
            None,
            "NoKey",
        ),
        (
            "passphrase + key file file, key file missing",
            &pwk,
            MaxIdentity::Password(pw(PASS_A, None, None)),
            None,
            "NoKey",
        ),
        (
            "passphrase + key file file, extra YubiKey response",
            &pwk,
            MaxIdentity::Password(pw(PASS_A, Some(KEYFILE_A), Some(&ya))),
            None,
            "NoKey",
        ),
        (
            "passphrase + key file file, a secret key",
            &pwk,
            MaxIdentity::Secret(&k),
            None,
            "NoKey",
        ),
        (
            "passphrase + key file + YubiKey file, wrong YubiKey response",
            &pwy,
            MaxIdentity::Password(pw(PASS_A, Some(KEYFILE_A), Some(&yb))),
            None,
            "NoKey",
        ),
        (
            "passphrase + key file + YubiKey file, YubiKey missing",
            &pwy,
            MaxIdentity::Password(pw(PASS_A, Some(KEYFILE_A), None)),
            None,
            "NoKey",
        ),
        (
            "signed file, another signer's public key",
            &signed,
            MaxIdentity::Secret(&k),
            Some(&s2.public),
            "Signature",
        ),
        (
            "signed file, --signer key without signature keys",
            &signed,
            MaxIdentity::Secret(&k),
            Some(&other.public),
            "Signature",
        ),
        (
            "signed file, no --signer",
            &signed,
            MaxIdentity::Secret(&k),
            None,
            "Signature",
        ),
        (
            "unsigned file, --signer given",
            &pk,
            MaxIdentity::Secret(&k),
            Some(&s.public),
            "Signature",
        ),
    ];
    let bench = Bench::new("wrong");
    for (what, bytes, id, signer, want) in &cases {
        let t0 = Instant::now();
        let e = bench.refuse(bytes, id, *signer, false, what);
        assert_eq!(class(&e), *want, "{what}: {e}");
        println!(
            "TAMPER-MAX | {what} | refused: {} in {:.1} s (measured) | \"{e}\" | {DISK}",
            class(&e),
            t0.elapsed().as_secs_f64()
        );
    }
}

/// Authenticated files whose Padmé padding is wrong (built with the test hook):
/// non-zero padding bytes, and a padded length that is not Padmé's.
#[test]
fn tampered_padme_padding() {
    let k = MaxSecret::generate(false).unwrap();
    let req = pub_req(&k.public, None);
    let bench = Bench::new("padding");
    let mut n = 0;
    for size in [100usize, 65_000, 65_537] {
        let data = content(size, 10);
        let m = meta("p.bin", size);
        let unpadded = (m.encode().len() + size) as u64;
        let good = max::padme(unpadded);
        let mut variants: Vec<(String, u8, Option<u64>)> = vec![
            (
                format!("padding byte 0x01 ({} padding bytes)", good - unpadded),
                1,
                None,
            ),
            ("padding byte 0x80".into(), 0x80, None),
        ];
        variants.push(("no padding (length not Padmé's)".into(), 0, Some(unpadded)));
        variants.push(("one zero byte more than Padmé".into(), 0, Some(good + 1)));
        for (what, byte, total) in variants {
            if good == unpadded && total.is_none() {
                continue;
            }
            if total == Some(unpadded) && good == unpadded {
                continue;
            }
            let mut file = Vec::new();
            max::encrypt_stream_bad_padding(&req, &m, &mut &data[..], &mut file, byte, total)
                .unwrap();
            let e = bench.refuse(
                &file,
                &MaxIdentity::Secret(&k),
                None,
                n % 2 == 1,
                &format!("size {size}: {what}"),
            );
            assert!(
                matches!(e, Error::Metadata(_)) && e.to_string().contains("padding"),
                "size {size}: {what}: {e}"
            );
            println!(
                "TAMPER-MAX | Padmé padding, content {size} bytes: {what} | refused: \"{e}\" | {DISK}"
            );
            n += 1;
        }
    }
    assert!(n >= 10);
}

/// A Max secret-key file is never decrypted to disk, and a damaged one is refused.
#[test]
fn secret_key_file_cases() {
    let s = MaxSecret::generate(false).unwrap();
    let dir = scratch("skfile");
    let kp = dir.join("k.key");
    max::write_secret_key_file(
        &kp,
        &s,
        pw(PASS_A, Some(KEYFILE_A), None),
        PasswordParams::FLOOR,
    )
    .unwrap();
    let bytes = fs::read(&kp).unwrap();
    let bench = Bench::new("skfile");
    let e = bench.refuse(
        &bytes,
        &MaxIdentity::Password(pw(PASS_A, Some(KEYFILE_A), None)),
        None,
        false,
        "secret-key file as a normal file",
    );
    assert!(matches!(e, Error::Malformed(_)), "{e}");
    println!("TAMPER-MAX | Max secret-key file given to decrypt | refused: \"{e}\" | {DISK}");
    let mut bad = bytes.clone();
    let l = bad.len();
    bad[l - 100] ^= 1;
    let p2 = dir.join("bad.key");
    fs::write(&p2, &bad).unwrap();
    let e = max::read_secret_key_file(&p2, pw(PASS_A, Some(KEYFILE_A), None))
        .err()
        .expect("damaged key accepted");
    println!(
        "TAMPER-MAX | Max secret-key file, one bit flipped in the payload | refused: {} \"{e}\" | read in memory, never written to disk (by design)",
        class(&e)
    );
}
