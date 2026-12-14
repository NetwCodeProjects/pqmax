//! Writes the fuzz identities and seed corpora into tests/fuzz (SPEC §9.6). Test
//! data only: the identities are unencrypted test key pairs used by
//! `pqmax_core::fuzz::decrypt` and nowhere else. Runs no password derivation
//! (password-stanza seeds come from the committed golden files). Refuses to
//! overwrite existing identities.
//!
//!     cargo run --release -p pqmax-core --example make_fuzz_seeds
#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};

use pqmax_core::keys::SecretBundle;
use pqmax_core::max::{self, MaxEncryptRequest, MaxRecipient, MaxSecret};
use pqmax_core::payload::{self, EncryptRequest, Metadata, RecipientSpec};
use pqmax_core::{Profile, format};

fn main() {
    // liboqs McEliece-8192128 key generation needs more than the 1 MiB main-thread stack.
    std::thread::Builder::new()
        .stack_size(64 << 20)
        .spawn(run)
        .unwrap()
        .join()
        .unwrap();
}

fn put(dir: &Path, name: &str, data: &[u8]) {
    fs::create_dir_all(dir).unwrap();
    fs::write(dir.join(name), data).unwrap();
}

fn meta(name: &str, size: usize) -> Metadata {
    Metadata {
        name: name.into(),
        size: size as u64,
        mtime_secs: 1_765_670_400,
        mtime_nanos: 0,
    }
}

fn plain(n: usize) -> Vec<u8> {
    (0..n as u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect()
}

/// One-bit mutants at the first and last byte of each field (the M3 per-field
/// map, FORMAT.md §2–§4 and §13–§15), bit 0 flipped.
fn field_mutants(out: &Path, stem: &str, file: &[u8], bounds: &[usize]) -> usize {
    let mut n = 0;
    for w in bounds.windows(2) {
        for pos in [w[0], w[1] - 1] {
            let mut m = file.to_vec();
            m[pos] ^= 1;
            put(out, &format!("{stem}-flip-{pos:05}"), &m);
            n += 1;
        }
    }
    n
}

fn run() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests");
    let fz = root.join("fuzz");
    let golden = root.join("golden");
    if fz.join("identity-max.bin").exists() {
        eprintln!(
            "{} already holds the fuzz identities; refusing to overwrite",
            fz.display()
        );
        std::process::exit(1);
    }
    let std_id = SecretBundle::generate(Profile::Standard, true).unwrap();
    let max_id = MaxSecret::generate(true).unwrap();
    put(&fz, "identity-standard.bin", &std_id.to_bytes());
    put(&fz, "identity-max.bin", &max_id.to_bytes());

    let seeds = fz.join("seeds");
    let (sh, ss, sm, sk, sd) = (
        seeds.join("header"),
        seeds.join("stanza"),
        seeds.join("metadata"),
        seeds.join("keyfile"),
        seeds.join("decrypt"),
    );

    // Files encrypted to the fuzz identities (public-key stanzas only).
    let mut files: Vec<(String, Vec<u8>)> = Vec::new();
    for (size, signed) in [
        (0, false),
        (1, false),
        (100, false),
        (70_000, false),
        (100, true),
    ] {
        let p = plain(size);
        let mut out = Vec::new();
        payload::encrypt_stream(
            &EncryptRequest {
                recipients: vec![RecipientSpec::Public(&std_id.public)],
                signer: signed.then_some(&std_id),
                secret_key_file: false,
            },
            &meta("seed.bin", size),
            &mut &p[..],
            &mut out,
        )
        .unwrap();
        files.push((
            format!("std-{size}{}", if signed { "-signed" } else { "" }),
            out,
        ));
        let mut out = Vec::new();
        max::encrypt_stream(
            &MaxEncryptRequest {
                recipients: vec![MaxRecipient::Public(&max_id.public)],
                signer: signed.then_some(&max_id),
                secret_key_file: false,
            },
            &meta("seed.bin", size),
            &mut &p[..],
            &mut out,
        )
        .unwrap();
        files.push((
            format!("max-{size}{}", if signed { "-signed" } else { "" }),
            out,
        ));
    }
    // Golden files of both profiles (other recipients and password stanzas).
    let mut golden_files: Vec<(String, Vec<u8>)> = Vec::new();
    for (prof, names) in [
        (
            "standard",
            &[
                "public-key.pqx",
                "password.pqx",
                "signed.pqx",
                "recipient.key",
                "signer.key",
            ][..],
        ),
        (
            "max",
            &[
                "public-key.pqx",
                "password-keyfile.pqx",
                "password-generated.pqx",
                "signed.pqx",
                "recipient.key",
            ][..],
        ),
    ] {
        for n in names {
            golden_files.push((
                format!("golden-{prof}-{n}"),
                fs::read(golden.join(prof).join(n)).unwrap(),
            ));
        }
    }

    let mut counts = [0usize; 5];
    for (name, f) in files.iter().chain(golden_files.iter()) {
        put(&sd, name, f);
        counts[4] += 1;
        let max_file = f[10] == Profile::Max.code();
        let hlen = if max_file {
            max::parse_header(&mut &f[..]).unwrap().raw.len()
        } else {
            format::parse_header(&mut &f[..]).unwrap().raw.len()
        };
        put(&sh, name, &f[..hlen]);
        counts[0] += 1;
        // Stanza target input: selector ‖ count ‖ stanzas ‖ MACs.
        let start = if max_file { 98 } else { 82 };
        let sel = u8::from(max_file)
            | if f[11] & format::FLAG_SECRET_KEY != 0 {
                2
            } else {
                0
            };
        let count = u16::from_be_bytes([f[start - 2], f[start - 1]]) as u8;
        let mut s = vec![sel, count];
        s.extend(&f[start..hlen]);
        put(&ss, name, &s);
        counts[1] += 1;
    }
    // Per-field mutants of the small (100-byte) unsigned files.
    let std100 = &files.iter().find(|(n, _)| n == "std-100").unwrap().1;
    let h = format::parse_header(&mut &std100[..]).unwrap().raw.len();
    let std_bounds = [
        0,
        8,
        10,
        11,
        12,
        44,
        76,
        80,
        82,
        83,
        87,
        87 + 1568,
        87 + 1568 + 97,
        87 + 1568 + 97 + 80,
        h,
        std100.len() - 48,
        std100.len(),
    ];
    assert_eq!(h, 87 + 1568 + 97 + 80 + 48);
    counts[4] += field_mutants(&sd, "std-100", std100, &std_bounds);
    let max100 = &files.iter().find(|(n, _)| n == "max-100").unwrap().1;
    let h = max::parse_header(&mut &max100[..]).unwrap().raw.len();
    let mut max_bounds = vec![0, 8, 10, 11, 12, 44, 76, 92, 96, 98, 99, 103];
    for l in [1568, 21_696, 208, 14_421, 133, 24, 96, 64, 64] {
        max_bounds.push(max_bounds.last().unwrap() + l);
    }
    assert_eq!(*max_bounds.last().unwrap(), h);
    max_bounds.extend([max100.len() - 64, max100.len()]);
    counts[4] += field_mutants(&sd, "max-100", max100, &max_bounds);

    // Metadata records.
    for (i, m) in [
        meta("a", 0),
        meta("seed.bin", 70_000),
        meta("名前 with spaces.txt", u64::MAX as usize),
        Metadata {
            name: "x".repeat(255),
            size: 1,
            mtime_secs: -1,
            mtime_nanos: 999_999_999,
        },
    ]
    .iter()
    .enumerate()
    {
        put(&sm, &format!("meta-{i}"), &m.encode());
        counts[2] += 1;
    }
    // Key files: selector ‖ bundle.
    let mut kf = |name: &str, sel: u8, b: &[u8]| {
        let mut v = vec![sel];
        v.extend(b);
        put(&sk, name, &v);
        counts[3] += 1;
    };
    kf(
        "std-pub",
        0,
        &fs::read(golden.join("standard/recipient.pub")).unwrap(),
    );
    kf(
        "std-pub-signing",
        0,
        &fs::read(golden.join("standard/signer.pub")).unwrap(),
    );
    kf(
        "max-pub-signing",
        1,
        &fs::read(golden.join("max/recipient.pub")).unwrap(),
    );
    kf("max-pub-fuzz-id", 1, &max_id.public.to_bytes());
    kf("std-secret", 2, &std_id.to_bytes());
    kf("max-secret", 3, &max_id.to_bytes());
    println!(
        "wrote {}: header {}, stanza {}, metadata {}, keyfile {}, decrypt {}",
        fz.display(),
        counts[0],
        counts[1],
        counts[2],
        counts[3],
        counts[4]
    );
}
