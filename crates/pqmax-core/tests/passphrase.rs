//! Generated passphrases and the SPEC §3 passphrase rules (M3-close, A17).
//!
//! - The embedded EFF Large Wordlist is the pinned file (digest, 7,776 lines,
//!   11111..66666).
//! - Generation: default/minimum 8 words (Standard) and 10 (Max), each word
//!   uniform over all 7,776 entries (rejection sampling, no modulo bias).
//! - Max without a key file never accepts a typed passphrase (not even 10 EFF
//!   words) and never prompts: pqmax generates one and shows it once on an
//!   interactive terminal; with redirected output it refuses.
//! - Typed passphrases need 20+ characters; Max accepts them only with --keyfile.
//! - A generated passphrase alone round-trips (Standard and Max), and never
//!   appears in any written file.
//!
//! Output lines start with `PASSPHRASE`.
#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use aws_lc_rs::digest;
use pqmax_core::max::{
    self, MaxEncryptRequest, MaxIdentity, MaxRecipient, PasswordFactors, PasswordParams,
};
use pqmax_core::payload::{self, Destination, EncryptRequest, Identity, RecipientSpec};
use pqmax_core::wordlist::{self, EFF_LARGE_WORDLIST, EFF_LARGE_WORDLIST_SHA256, WORD_COUNT};
use pqmax_core::{PBKDF2_MIN_ITERATIONS, Profile};

// Test secrets (tests only).
const KEYFILE: &[u8] = b"pqmax passphrase test key file: any bytes, kept secret";
const TYPED_OK: &[u8] = b"pqmax typed test passphrase 0042";
const TEN_EFF_WORDS: &[u8] =
    b"abacus abacus abacus abacus abacus abacus abacus abacus abacus abacus";

fn scratch(name: &str) -> PathBuf {
    let mut r = [0u8; 6];
    pqmax_core::random_fill(&mut r).unwrap();
    let d =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("pp-{name}-{}", pqmax_core::hex(&r)));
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

/// Runs pqmax with redirected stdout and stderr and a closed stdin.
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
fn embedded_wordlist_is_the_pinned_file() {
    let d = digest::digest(&digest::SHA256, EFF_LARGE_WORDLIST.as_bytes());
    assert_eq!(
        pqmax_core::hex(d.as_ref()),
        EFF_LARGE_WORDLIST_SHA256,
        "embedded wordlist digest"
    );
    assert_eq!(EFF_LARGE_WORDLIST.len(), 108_800);
    assert!(
        !EFF_LARGE_WORDLIST.contains('\r'),
        "LF line endings, as downloaded"
    );
    let lines: Vec<&str> = EFF_LARGE_WORDLIST.lines().collect();
    assert_eq!(lines.len(), WORD_COUNT);
    // Dice order: 11111, 11112, ..., 66666, every five-digit index over 1..=6 once.
    let mut expect = [1u8; 5];
    for (n, l) in lines.iter().enumerate() {
        let (idx, word) = l.split_once('\t').unwrap();
        let want: String = expect.iter().map(|d| char::from(b'0' + d)).collect();
        assert_eq!(idx, want, "line {}", n + 1);
        assert!(
            !word.is_empty() && word.chars().all(|c| c.is_ascii_lowercase() || c == '-'),
            "line {}: {word:?}",
            n + 1
        );
        for i in (0..5).rev() {
            if expect[i] < 6 {
                expect[i] += 1;
                break;
            }
            expect[i] = 1;
        }
    }
    let words = wordlist::words();
    let mut sorted = words.to_vec();
    sorted.sort();
    sorted.dedup();
    assert_eq!(sorted.len(), WORD_COUNT, "words are distinct");
    assert_eq!((words[0], words[WORD_COUNT - 1]), ("abacus", "zoom"));
    println!(
        "PASSPHRASE | embedded EFF Large Wordlist | SHA-256 {EFF_LARGE_WORDLIST_SHA256}, 108,800 bytes, 7,776 lines 11111..66666 in dice order, 7,776 distinct words | ok"
    );
}

#[test]
fn rejection_sampling_has_no_modulo_bias() {
    // Every 16-bit draw: each index is reached by exactly 8 accepted draws.
    let mut hits = vec![0u32; WORD_COUNT];
    let mut rejected = 0;
    for v in 0..=u16::MAX {
        match wordlist::index_from_draw(v) {
            Some(i) => hits[i] += 1,
            None => rejected += 1,
        }
    }
    assert!(
        hits.iter().all(|&h| h == 8),
        "each index reached exactly 8 times"
    );
    assert_eq!(rejected, 65_536 - 62_208);
    println!(
        "PASSPHRASE | rejection sampling over all 65,536 draws | every index accepted exactly 8 times; 3,328 draws rejected | no modulo bias | ok"
    );
}

#[test]
fn generated_word_counts_membership_and_limits() {
    let list = wordlist::words();
    for (profile, n) in [(Profile::Standard, 8), (Profile::Max, 10)] {
        assert_eq!(wordlist::min_words(profile), n);
        for k in [n, n + 1, 64] {
            let p = wordlist::generate(profile, k).unwrap();
            let w: Vec<&str> = p.split(' ').collect();
            assert_eq!(w.len(), k);
            assert!(
                w.iter().all(|x| list.contains(x)),
                "every word is in the list"
            );
        }
        assert!(
            wordlist::generate(profile, n - 1).is_err(),
            "{} below minimum accepted",
            profile.name()
        );
        assert!(
            wordlist::generate(profile, 65).is_err(),
            "above 64 accepted"
        );
    }
    println!(
        "PASSPHRASE | generation | Standard 8 words, Max 10 words by default; every word from the list; 7 / 9 words and 65 words refused | ok"
    );
}

/// Chi-square sanity check over 777,600 generated words (100 expected per word).
#[test]
fn generated_words_are_uniform_over_all_7776() {
    let index: HashMap<&str, usize> = wordlist::words()
        .iter()
        .enumerate()
        .map(|(i, w)| (*w, i))
        .collect();
    let mut counts = vec![0u64; WORD_COUNT];
    let draws = 12_150 * 64;
    for _ in 0..12_150 {
        let p = wordlist::generate(Profile::Standard, 64).unwrap();
        for w in p.split(' ') {
            counts[index[w]] += 1;
        }
    }
    let expected = draws as f64 / WORD_COUNT as f64;
    let chi2: f64 = counts
        .iter()
        .map(|&c| (c as f64 - expected).powi(2) / expected)
        .sum();
    let dof = (WORD_COUNT - 1) as f64;
    let sd = (2.0 * dof).sqrt();
    let unseen = counts.iter().filter(|&&c| c == 0).count();
    assert_eq!(unseen, 0, "every word appears");
    assert!(
        (chi2 - dof).abs() < 6.0 * sd,
        "chi-square {chi2:.0} vs {dof} ± 6·{sd:.0}"
    );
    // Max draws through the two-source mix: membership and coverage on a smaller sample.
    let mut seen = vec![false; WORD_COUNT];
    for _ in 0..1_000 {
        for w in wordlist::generate(Profile::Max, 64).unwrap().split(' ') {
            seen[index[w]] = true;
        }
    }
    let max_cov = seen.iter().filter(|&&s| s).count();
    assert!(
        max_cov > 7_000,
        "Max draws cover {max_cov} of 7,776 words in 64,000 draws"
    );
    println!(
        "PASSPHRASE | uniformity (Standard, AWS-LC generator) | {draws} words: chi-square {chi2:.0} for {dof} degrees of freedom (accept {:.0}..{:.0}); min {} max {} per word; every word seen | Max (two-source mix): 64,000 words cover {max_cov} of 7,776 | ok",
        dof - 6.0 * sd,
        dof + 6.0 * sd,
        counts.iter().min().unwrap(),
        counts.iter().max().unwrap()
    );
}

#[test]
fn cli_passphrase_command() {
    let dir = scratch("cmd");
    for (args, want) in [
        (vec!["passphrase"], 8usize),
        (vec!["passphrase", "--profile", "max"], 10),
        (vec!["passphrase", "--words", "12"], 12),
    ] {
        let (c, out, err) = run(&dir, &args);
        assert_eq!(c, 0, "{args:?}: {err}");
        assert_eq!(out.split_whitespace().count(), want, "{args:?}");
    }
    for args in [
        vec!["passphrase", "--words", "7"],
        vec!["passphrase", "--profile", "max", "--words", "9"],
        vec!["passphrase", "--words", "65"],
    ] {
        let (c, out, err) = run(&dir, &args);
        assert_eq!(c, 10, "{args:?}: {err}");
        assert!(out.is_empty() && err.contains("cause") && err.contains("remedy"));
    }
    println!(
        "PASSPHRASE | CLI `pqmax passphrase` | 8 words (standard), 10 (--profile max), 12 (--words 12) | --words 7, --profile max --words 9, --words 65 refused with exit 10 | ok"
    );
}

/// A17: Max without a key file never accepts typed input and never prompts.
#[test]
fn cli_max_typed_passphrase_rules() {
    let dir = scratch("a17");
    fs::write(dir.join("ten-eff-words.txt"), TEN_EFF_WORDS).unwrap();
    fs::write(dir.join("typed.txt"), TYPED_OK).unwrap();
    fs::write(dir.join("short.txt"), b"too short 123").unwrap();
    fs::write(dir.join("kf.bin"), KEYFILE).unwrap();
    fs::write(dir.join("in.bin"), b"hello pqmax").unwrap();
    type Case<'a> = (&'a str, Vec<&'a str>, i32, &'a str);
    let cases: Vec<Case<'_>> = vec![
        (
            "Max encrypt, 10 EFF words typed, no --keyfile",
            vec![
                "encrypt",
                "--profile",
                "max",
                "--password",
                "--passphrase-file",
                "ten-eff-words.txt",
                "in.bin",
                "-o",
                "a.pqx",
            ],
            4,
            "only together with --keyfile",
        ),
        (
            "Max keygen, 10 EFF words typed, no --keyfile",
            vec![
                "keygen",
                "--profile",
                "max",
                "-o",
                "k1",
                "--passphrase-file",
                "ten-eff-words.txt",
            ],
            4,
            "only together with --keyfile",
        ),
        (
            "Max encrypt, no --keyfile, no passphrase given, stdout redirected",
            vec![
                "encrypt",
                "--profile",
                "max",
                "--password",
                "in.bin",
                "-o",
                "b.pqx",
            ],
            4,
            "interactive terminal",
        ),
        (
            "Max keygen, no --keyfile, stdout redirected",
            vec!["keygen", "--profile", "max", "-o", "k2"],
            4,
            "interactive terminal",
        ),
        (
            "Max encrypt --keyfile --generate, stdout redirected",
            vec![
                "encrypt",
                "--profile",
                "max",
                "--password",
                "--generate",
                "--keyfile",
                "kf.bin",
                "in.bin",
                "-o",
                "c.pqx",
            ],
            4,
            "interactive terminal",
        ),
        (
            "Standard encrypt --generate, stdout redirected",
            vec![
                "encrypt",
                "--password",
                "--generate",
                "in.bin",
                "-o",
                "d.pqx",
            ],
            4,
            "interactive terminal",
        ),
        (
            "Standard keygen --generate, stdout redirected",
            vec!["keygen", "--profile", "standard", "-o", "k3", "--generate"],
            4,
            "interactive terminal",
        ),
        (
            "Standard typed passphrase under 20 characters",
            vec![
                "encrypt",
                "--password",
                "--passphrase-file",
                "short.txt",
                "in.bin",
                "-o",
                "e.pqx",
            ],
            10,
            "at least 20",
        ),
        (
            "Max typed passphrase under 20 characters, with --keyfile",
            vec![
                "encrypt",
                "--profile",
                "max",
                "--password",
                "--passphrase-file",
                "short.txt",
                "--keyfile",
                "kf.bin",
                "in.bin",
                "-o",
                "f.pqx",
            ],
            10,
            "at least 20",
        ),
    ];
    for (what, args, want, text) in &cases {
        let before = entries(&dir);
        let (c, out, err) = run(&dir, args);
        assert_eq!(c, *want, "{what}: {out}{err}");
        assert!(err.contains(text), "{what}: {err}");
        assert!(
            out.is_empty(),
            "{what}: nothing on redirected stdout (no passphrase shown): {out}"
        );
        assert_eq!(entries(&dir), before, "{what}: files were written");
        // The cause is wrapped to 60 columns with a 10-space hanging indent; log it whole.
        let joined = err.replace(
            "
          ",
            " ",
        );
        let cause = joined
            .lines()
            .find(|l| l.trim_start().starts_with("cause"))
            .unwrap_or("")
            .trim();
        println!(
            "PASSPHRASE | CLI refusal | {what} | exit {c}, stdout empty, nothing written | {cause}"
        );
    }
    // Max with --keyfile: a typed passphrase of 20+ characters is accepted, and it opens.
    let (c, out, err) = run(
        &dir,
        &[
            "encrypt",
            "--profile",
            "max",
            "--password",
            "--passphrase-file",
            "typed.txt",
            "--keyfile",
            "kf.bin",
            "in.bin",
            "-o",
            "ok.pqx",
        ],
    );
    assert_eq!(c, 0, "{out}{err}");
    // The CLI wraps values to 60 columns with a 12-space hanging indent; undo it.
    let out = out.replace(
        "
            ",
        " ",
    );
    assert!(out.contains("1 passphrase + key file"), "{out}");
    fs::create_dir(dir.join("out")).unwrap();
    let (c, out, err) = run(
        &dir,
        &[
            "decrypt",
            "--password",
            "--passphrase-file",
            "typed.txt",
            "--keyfile",
            "kf.bin",
            "ok.pqx",
            "-o",
            "out",
        ],
    );
    assert_eq!(c, 0, "{out}{err}");
    assert_eq!(
        fs::read(dir.join("out").join("in.bin")).unwrap(),
        b"hello pqmax"
    );
    println!(
        "PASSPHRASE | CLI Max typed passphrase (20+ characters) with --keyfile | encrypt and decrypt exit 0, content identical | ok"
    );
}

/// A generated passphrase alone opens the file (Standard and Max), and appears in no written file.
#[test]
fn generated_passphrase_alone_round_trips() {
    let dir = scratch("gen");
    let data: Vec<u8> = (0..100_000u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8)
        .collect();
    let input = dir.join("plain.bin");
    fs::write(&input, &data).unwrap();

    // Max: 10 generated words, no key file, Argon2id floor.
    let pmax = wordlist::generate(Profile::Max, 10).unwrap();
    let req = MaxEncryptRequest {
        recipients: vec![MaxRecipient::Password {
            factors: PasswordFactors {
                passphrase: pmax.as_bytes(),
                keyfile: None,
                yubikey: None,
            },
            params: PasswordParams::FLOOR,
        }],
        signer: None,
        secret_key_file: false,
    };
    let enc = dir.join("max.pqx");
    max::encrypt_file(&input, &enc, &req).unwrap();
    let h = max::parse_header(&mut &fs::read(&enc).unwrap()[..]).unwrap();
    assert!(
        matches!(&h.stanzas[0], max::MaxStanza::Password { factors: 0, .. }),
        "password-only stanza"
    );
    let out = dir.join("out-max");
    fs::create_dir(&out).unwrap();
    let id = MaxIdentity::Password(PasswordFactors {
        passphrase: pmax.as_bytes(),
        keyfile: None,
        yubikey: None,
    });
    let (path, _) = max::decrypt_file(&enc, &Destination::Dir(out.clone()), &id, None).unwrap();
    assert_eq!(fs::read(&path).unwrap(), data);
    // A wrong generated passphrase is refused.
    let other = wordlist::generate(Profile::Max, 10).unwrap();
    let wrong = MaxIdentity::Password(PasswordFactors {
        passphrase: other.as_bytes(),
        keyfile: None,
        yubikey: None,
    });
    let out2 = dir.join("out-wrong");
    fs::create_dir(&out2).unwrap();
    assert!(max::decrypt_file(&enc, &Destination::Dir(out2.clone()), &wrong, None).is_err());
    assert!(entries(&out2).is_empty());

    // Standard: 8 generated words, PBKDF2 floor.
    let pstd = wordlist::generate(Profile::Standard, 8).unwrap();
    let sreq = EncryptRequest {
        recipients: vec![RecipientSpec::Passphrase {
            passphrase: pstd.as_bytes(),
            iterations: PBKDF2_MIN_ITERATIONS,
        }],
        signer: None,
        secret_key_file: false,
    };
    let senc = dir.join("std.pqx");
    payload::encrypt_file(&input, &senc, &sreq).unwrap();
    let sout = dir.join("out-std");
    fs::create_dir(&sout).unwrap();
    let (spath, _) = payload::decrypt_file(
        &senc,
        &Destination::Dir(sout),
        &Identity::Passphrase(pstd.as_bytes()),
        None,
    )
    .unwrap();
    assert_eq!(fs::read(&spath).unwrap(), data);

    // Neither passphrase (nor any of its words' run) appears in any written file.
    let mut files = 0;
    for d in [&dir, &out, &out2, &dir.join("out-std")] {
        for e in fs::read_dir(d).unwrap() {
            let p = e.unwrap().path();
            if p.is_file() {
                let b = fs::read(&p).unwrap();
                for pass in [pmax.as_bytes(), pstd.as_bytes()] {
                    assert!(
                        !b.windows(pass.len()).any(|w| w == pass),
                        "{} contains a passphrase",
                        p.display()
                    );
                }
                files += 1;
            }
        }
    }
    println!(
        "PASSPHRASE | generated passphrase alone | Max 10 words (no key file, Argon2id floor, factors 0x00) and Standard 8 words (PBKDF2 600,000): 100,000-byte round trips ok; wrong generated passphrase refused, nothing written; the passphrases appear in none of the {files} written files | ok"
    );
}
