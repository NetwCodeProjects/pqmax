//! Generated passphrases from the EFF Large Wordlist (SPEC §3, §7).
//!
//! Wordlist: the EFF Large Wordlist for passphrases, by the Electronic Frontier
//! Foundation (https://www.eff.org/dice), CC BY 3.0 US. Downloaded once on
//! 2026-12-14 with the owner's approval (msg 275) and embedded unchanged; its
//! SHA-256 is pinned in tests/vectors/MANIFEST.md and checked by a test. pqmax
//! makes no network access.
//!
//! Each word is drawn uniformly from the 7,776 entries by rejection sampling on
//! 16-bit values: a draw `v < 62,208` (= 8 × 7,776) gives index `v mod 7,776`
//! with no modulo bias; larger draws are discarded. One word carries
//! log2(7,776) ≈ 12.92 bits, so 8 words ≈ 103 bits and 10 words ≈ 129 bits.

use std::sync::OnceLock;

use zeroize::Zeroizing;

use crate::{Error, Profile, Result};

/// The embedded file, byte for byte as downloaded.
pub const EFF_LARGE_WORDLIST: &str = include_str!("../data/eff_large_wordlist.txt");
/// SHA-256 of [`EFF_LARGE_WORDLIST`] (tests/vectors/MANIFEST.md).
pub const EFF_LARGE_WORDLIST_SHA256: &str =
    "addd35536511597a02fa0a9ff1e5284677b8883b83e986e43f15a3db996b903e";
pub const WORD_COUNT: usize = 7_776;
/// Words per generated passphrase: Standard (SPEC §3: 8 words) and Max (≥ 10 words).
pub const STANDARD_WORDS: usize = 8;
pub const MAX_WORDS: usize = 10;
/// Upper bound for `--words`, so a typo cannot ask for an unbounded output.
pub const MAX_WORDS_LIMIT: usize = 64;
const ACCEPT_BELOW: u16 = (WORD_COUNT * 8) as u16; // 62,208

static WORDS: OnceLock<Vec<&'static str>> = OnceLock::new();

/// The 7,776 words in dice order. Panics only if the embedded file is not the
/// pinned one (a build error the digest test catches).
pub fn words() -> &'static [&'static str] {
    WORDS.get_or_init(|| {
        let w: Vec<&'static str> = EFF_LARGE_WORDLIST
            .lines()
            .map(|l| l.split('\t').nth(1).expect("wordlist line has a tab"))
            .collect();
        assert_eq!(
            w.len(),
            WORD_COUNT,
            "embedded wordlist has {} lines",
            w.len()
        );
        w
    })
}

/// Minimum (= default) word count for a profile.
pub fn min_words(profile: Profile) -> usize {
    match profile {
        Profile::Standard => STANDARD_WORDS,
        Profile::Max => MAX_WORDS,
    }
}

/// Maps one 16-bit draw to a word index, or `None` when the draw is rejected.
pub fn index_from_draw(v: u16) -> Option<usize> {
    (v < ACCEPT_BELOW).then_some(v as usize % WORD_COUNT)
}

/// A generated passphrase of `n` words separated by single spaces. Standard draws
/// from the AWS-LC generator; Max from the two-source mix (FORMAT.md §16.4).
pub fn generate(profile: Profile, n: usize) -> Result<Zeroizing<String>> {
    let min = min_words(profile);
    if n < min {
        return Err(Error::Passphrase(format!(
            "{n} words is below the {} minimum of {min} words",
            profile.name()
        )));
    }
    if n > MAX_WORDS_LIMIT {
        return Err(Error::Passphrase(format!(
            "{n} words is above the limit of {MAX_WORDS_LIMIT}"
        )));
    }
    let list = words();
    let mut out = Zeroizing::new(String::with_capacity(n * 10));
    let mut picked = 0;
    let mut buf = Zeroizing::new([0u8; 64]);
    while picked < n {
        match profile {
            Profile::Standard => crate::random_fill(&mut buf[..])?,
            Profile::Max => crate::max::random_fill(&mut buf[..])?,
        }
        for pair in buf.chunks_exact(2) {
            if picked == n {
                break;
            }
            if let Some(i) = index_from_draw(u16::from_be_bytes([pair[0], pair[1]])) {
                if picked > 0 {
                    out.push(' ');
                }
                out.push_str(list[i]);
                picked += 1;
            }
        }
    }
    Ok(out)
}
