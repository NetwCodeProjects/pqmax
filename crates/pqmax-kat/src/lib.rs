//! Test-only helpers for the pqmax known-answer gate.
//!
//! Every KAT test prints one line per (algorithm, library, test type, vector
//! file) in this form, so `evidence/m1/kat-results.txt` can be read directly:
//!
//! ```text
//! KAT | <algorithm> | <library> | <test type> | <file> | sha256=<hex> | passed=N failed=N not_reachable=N [reasons]
//! ```
//!
//! A test fails if any case fails, or if nothing passed. Cases the shipped API
//! cannot reach are counted separately and never as passed.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

/// `pqmax/tests/vectors`.
pub fn vectors_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/vectors")
}

/// Reads a vector file given relative to `tests/vectors`.
pub fn read(rel: &str) -> Vec<u8> {
    let path = vectors_dir().join(rel);
    std::fs::read(&path).unwrap_or_else(|e| panic!("vector file {}: {e}", path.display()))
}

pub fn read_text(rel: &str) -> String {
    String::from_utf8(read(rel)).expect("vector file is not UTF-8")
}

pub fn json(rel: &str) -> serde_json::Value {
    serde_json::from_slice(&read(rel)).expect("vector file is not valid JSON")
}

/// Decodes hex, ignoring whitespace and `:`; an odd digit count gets a leading zero.
pub fn hex(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s
        .bytes()
        .filter(|b| !b.is_ascii_whitespace() && *b != b':')
        .collect();
    let mut padded = Vec::with_capacity(digits.len() + 1);
    if digits.len() % 2 == 1 {
        padded.push(b'0');
    }
    padded.extend_from_slice(&digits);
    padded
        .chunks(2)
        .map(|p| {
            let s = std::str::from_utf8(p).expect("hex");
            u8::from_str_radix(s, 16).unwrap_or_else(|_| panic!("bad hex digits {s:?}"))
        })
        .collect()
}

pub fn to_hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        let _ = write!(s, "{x:02X}");
    }
    s
}

/// Fits a big-endian integer to `len` bytes: strips surplus leading zero bytes
/// (CAVP prints some P-521 values with extra zeros) and left-pads short values.
/// A value with non-zero surplus bytes is returned unchanged, so the library
/// sees (and must reject) the over-long encoding.
pub fn fit(b: &[u8], len: usize) -> Vec<u8> {
    let mut v = b;
    while v.len() > len && v[0] == 0 {
        v = &v[1..];
    }
    left_pad(v, len)
}

/// Left-pads `b` with zeros to `len` bytes; longer input is returned unchanged.
pub fn left_pad(b: &[u8], len: usize) -> Vec<u8> {
    if b.len() >= len {
        return b.to_vec();
    }
    let mut v = vec![0u8; len - b.len()];
    v.extend_from_slice(b);
    v
}

pub fn sha256_hex(data: &[u8]) -> String {
    to_hex(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, data).as_ref()).to_lowercase()
}

/// Short hex for failure messages (vectors are public test data, not secrets).
pub fn short(b: &[u8]) -> String {
    let h = to_hex(b);
    if h.len() > 48 {
        format!("{}..({} bytes)", &h[..48], b.len())
    } else {
        h
    }
}

// ---------------------------------------------------------------------------
// Result tally

pub struct Tally {
    algorithm: String,
    library: String,
    test_type: String,
    file: String,
    sha256: String,
    passed: usize,
    failed: usize,
    unreachable: BTreeMap<String, usize>,
    failures: Vec<String>,
}

impl Tally {
    /// `file` is relative to `tests/vectors`; its SHA-256 is printed so the
    /// result can be matched to `MANIFEST.md`.
    pub fn new(algorithm: &str, library: &str, test_type: &str, file: &str) -> Self {
        Self {
            algorithm: algorithm.into(),
            library: library.into(),
            test_type: test_type.into(),
            file: file.into(),
            sha256: sha256_hex(&read(file)),
            passed: 0,
            failed: 0,
            unreachable: BTreeMap::new(),
            failures: Vec::new(),
        }
    }

    pub fn check(
        &mut self,
        case: impl std::fmt::Display,
        ok: bool,
        detail: impl FnOnce() -> String,
    ) {
        if ok {
            self.passed += 1;
        } else {
            self.failed += 1;
            self.failures.push(format!("{case}: {}", detail()));
        }
    }

    /// Compares expected and actual bytes.
    pub fn eq(&mut self, case: impl std::fmt::Display, expected: &[u8], actual: &[u8]) {
        let ok = expected == actual;
        self.check(case, ok, || {
            format!("expected {} got {}", short(expected), short(actual))
        });
    }

    pub fn unreachable(&mut self, reason: &str) {
        *self.unreachable.entry(reason.to_string()).or_default() += 1;
    }

    pub fn passed(&self) -> usize {
        self.passed
    }

    /// Prints the result line and enforces the gate.
    pub fn finish(self) {
        self.finish_inner(true);
    }

    /// Like [`Tally::finish`], for a test type that may be entirely not
    /// reachable. Failures still fail the test.
    pub fn finish_any(self) {
        self.finish_inner(false);
    }

    fn finish_inner(self, require_pass: bool) {
        let nr: usize = self.unreachable.values().sum();
        let reasons = if self.unreachable.is_empty() {
            String::new()
        } else {
            let r: Vec<String> = self
                .unreachable
                .iter()
                .map(|(k, v)| format!("{v}: {k}"))
                .collect();
            format!(" [{}]", r.join("; "))
        };
        for f in &self.failures {
            println!(
                "FAIL | {} | {} | {} | {} | {f}",
                self.algorithm, self.library, self.test_type, self.file
            );
        }
        println!(
            "KAT | {} | {} | {} | {} | sha256={} | passed={} failed={} not_reachable={}{}",
            self.algorithm,
            self.library,
            self.test_type,
            self.file,
            self.sha256,
            self.passed,
            self.failed,
            nr,
            reasons
        );
        assert_eq!(
            self.failed, 0,
            "{} {} {}: {} vector(s) failed",
            self.algorithm, self.test_type, self.file, self.failed
        );
        if require_pass {
            assert!(
                self.passed > 0,
                "{} {} {}: no vector passed",
                self.algorithm,
                self.test_type,
                self.file
            );
        }
    }
}

// ---------------------------------------------------------------------------
// NIST CAVP response-file parser

/// One CAVP record with the bracketed section headers in force when it was read.
#[derive(Debug, Clone)]
pub struct CavpRecord {
    pub header: BTreeMap<String, String>,
    pub fields: Vec<(String, String)>,
}

impl CavpRecord {
    pub fn get(&self, k: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(a, _)| a == k)
            .map(|(_, v)| v.as_str())
    }
    pub fn req(&self, k: &str) -> &str {
        self.get(k)
            .unwrap_or_else(|| panic!("CAVP field {k} missing in {:?}", self.fields))
    }
    pub fn has(&self, k: &str) -> bool {
        self.get(k).is_some()
    }
}

/// Parses `[Key = value]` / `[P-384,SHA-384]` headers and blank-line separated
/// `Key = value` records. A bare word (e.g. `FAIL`) is stored with an empty value.
/// A bracketed header that follows a record starts a new header block.
pub fn parse_cavp(text: &str) -> Vec<CavpRecord> {
    let mut out = Vec::new();
    let mut header = BTreeMap::new();
    let mut fields: Vec<(String, String)> = Vec::new();
    let mut header_fresh = false;
    let flush = |fields: &mut Vec<(String, String)>,
                 header: &BTreeMap<String, String>,
                 out: &mut Vec<CavpRecord>| {
        if !fields.is_empty() {
            out.push(CavpRecord {
                header: header.clone(),
                fields: std::mem::take(fields),
            });
        }
    };
    for raw in text.lines() {
        let line = raw.trim();
        if line.starts_with('#') {
            continue;
        }
        if line.is_empty() {
            flush(&mut fields, &header, &mut out);
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            flush(&mut fields, &header, &mut out);
            if !header_fresh {
                header.clear();
                header_fresh = true;
            }
            let inner = &line[1..line.len() - 1];
            match inner.split_once('=') {
                Some((k, v)) => header.insert(k.trim().to_string(), v.trim().to_string()),
                None => header.insert("_section".to_string(), inner.trim().to_string()),
            };
            continue;
        }
        header_fresh = false;
        match line.split_once('=') {
            Some((k, v)) => fields.push((k.trim().to_string(), v.trim().to_string())),
            None => fields.push((line.to_string(), String::new())),
        }
    }
    flush(&mut fields, &header, &mut out);
    out
}

// ---------------------------------------------------------------------------
// Plain-text helpers for RFC / draft / NESSIE / NIST sample files

/// Collects hex digits from `lines[start..]` until `stop` returns true. Lines that
/// are page furniture (RFC headers/footers, form feeds) are skipped.
pub fn hex_until(lines: &[&str], start: usize, stop: impl Fn(&str) -> bool) -> (Vec<u8>, usize) {
    let mut s = String::new();
    let mut i = start;
    while i < lines.len() {
        let l = lines[i];
        if is_page_furniture(l) || l.trim().is_empty() {
            i += 1;
            continue;
        }
        if stop(l) {
            break;
        }
        s.push_str(l);
        i += 1;
    }
    (hex(&s), i)
}

pub fn is_page_furniture(l: &str) -> bool {
    l.contains('\u{c}')
        || l.contains("[Page ")
        || l.starts_with("Internet-Draft")
        || l.starts_with("RFC ")
        || l.starts_with("Arciszewski")
        || l.starts_with("Krawczyk")
        || l.starts_with("Biryukov")
        || l.starts_with("Percival")
}

/// Minimal DER `SEQUENCE { INTEGER r, INTEGER s }` for ECDSA verification
/// vectors; r and s are unsigned big-endian.
pub fn ecdsa_der(r: &[u8], s: &[u8]) -> Vec<u8> {
    fn int(v: &[u8]) -> Vec<u8> {
        let mut v: Vec<u8> = v.iter().copied().skip_while(|b| *b == 0).collect();
        if v.is_empty() || v[0] & 0x80 != 0 {
            v.insert(0, 0);
        }
        let mut o = vec![0x02];
        o.extend(der_len(v.len()));
        o.extend(v);
        o
    }
    let mut body = int(r);
    body.extend(int(s));
    let mut o = vec![0x30];
    o.extend(der_len(body.len()));
    o.extend(body);
    o
}

fn der_len(n: usize) -> Vec<u8> {
    match n {
        0..=0x7f => vec![n as u8],
        0x80..=0xff => vec![0x81, n as u8],
        _ => vec![0x82, (n >> 8) as u8, n as u8],
    }
}
