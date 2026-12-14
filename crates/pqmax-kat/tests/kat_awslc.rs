//! Known-answer tests for every primitive pqmax takes from aws-lc-rs 1.20.0
//! (feature `fips`, AWS-LC FIPS-branch 4.3.0 in FIPS mode).
//!
//! Sources: NIST ACVP-Server json-files @ c719d09b, NIST CAVP response files,
//! RFC 5869 Appendix A, RFC 7914 §11. See tests/vectors/MANIFEST.md.
#![forbid(unsafe_code)]

use std::num::NonZeroU32;

use aws_lc_rs::encoding::AsRawBytes;
use aws_lc_rs::signature::KeyPair;
use aws_lc_rs::{aead, agreement, digest, hkdf, hmac, kem, pbkdf2, signature};
use pqmax_kat::{Tally, ecdsa_der, fit, hex, json, parse_cavp, read_text, short};
use serde_json::Value;

const LIB: &str = "aws-lc-rs 1.20.0 fips (AWS-LC 4.3.0)";

fn fips() {
    aws_lc_rs::try_fips_mode().expect("AWS-LC must run in FIPS mode for these KATs");
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str()
        .unwrap_or_else(|| panic!("field {k} missing or not a string"))
}
fn hx(v: &Value, k: &str) -> Vec<u8> {
    hex(s(v, k))
}
fn n(v: &Value, k: &str) -> u64 {
    v[k].as_u64()
        .unwrap_or_else(|| panic!("field {k} missing or not a number"))
}
fn groups(d: &Value) -> &Vec<Value> {
    d["testGroups"].as_array().expect("testGroups")
}
fn tests(g: &Value) -> &Vec<Value> {
    g["tests"].as_array().expect("tests")
}

// ---------------------------------------------------------------------------
// SHA-384, SHA-512, SHA3-512 (ACVP AFT, MCT, LDT)

fn sha_acvp(file: &str, alg: &'static digest::Algorithm, name: &str, sha3: bool) {
    fips();
    let d = json(file);
    let mut aft = Tally::new(name, LIB, "AFT", file);
    let mut mct = Tally::new(name, LIB, "MCT", file);
    let mut ldt = Tally::new(name, LIB, "LDT", file);
    for g in groups(&d) {
        for t in tests(g) {
            let id = n(t, "tcId");
            match s(g, "testType") {
                "AFT" => {
                    let bits = n(t, "len") as usize;
                    if bits % 8 != 0 {
                        aft.unreachable("bit-oriented message (len % 8 != 0); aws-lc-rs digest takes whole bytes");
                        continue;
                    }
                    let msg = &hx(t, "msg")[..bits / 8];
                    aft.eq(id, &hx(t, "md"), digest::digest(alg, msg).as_ref());
                }
                "MCT" => {
                    let alternate = g["mctVersion"].as_str() == Some("alternate");
                    let bits = n(t, "len") as usize;
                    let mut seed = hx(t, "msg")[..bits / 8].to_vec();
                    for (j, r) in t["resultsArray"]
                        .as_array()
                        .expect("resultsArray")
                        .iter()
                        .enumerate()
                    {
                        if sha3 {
                            // ACVP SHA-3 "standard" MCT: MD[i] = SHA3(MD[i-1]), 1000 times.
                            let mut md = seed.clone();
                            for _ in 0..1000 {
                                md = digest::digest(alg, &md).as_ref().to_vec();
                            }
                            seed = md;
                        } else if alternate {
                            // ACVP SHA-2 "alternate" MCT: M = A || B || C, then truncated
                            // or zero-padded to the initial message length.
                            let len = bits / 8;
                            let (mut a, mut b, mut c) = (seed.clone(), seed.clone(), seed.clone());
                            for _ in 0..1000 {
                                let mut m = a.clone();
                                m.extend_from_slice(&b);
                                m.extend_from_slice(&c);
                                m.resize(len, 0);
                                let md = digest::digest(alg, &m).as_ref().to_vec();
                                a = b;
                                b = c;
                                c = md;
                            }
                            seed = c;
                        } else {
                            // ACVP SHA-2 "standard" MCT: M[i] = MD[i-3] || MD[i-2] || MD[i-1].
                            let (mut a, mut b, mut c) = (seed.clone(), seed.clone(), seed.clone());
                            for _ in 3..1003 {
                                let mut m = a.clone();
                                m.extend_from_slice(&b);
                                m.extend_from_slice(&c);
                                let md = digest::digest(alg, &m).as_ref().to_vec();
                                a = b;
                                b = c;
                                c = md;
                            }
                            seed = c;
                        }
                        mct.eq(format!("{id}/{j}"), &hx(r, "md"), &seed);
                    }
                }
                "LDT" => {
                    let lm = &t["largeMsg"];
                    assert_eq!(s(lm, "expansionTechnique"), "repeating");
                    let content = hx(lm, "content");
                    let content_bits = n(lm, "contentLength") as usize;
                    assert_eq!(content_bits, content.len() * 8);
                    let full_bytes = n(lm, "fullLength") / 8;
                    let mut block = Vec::with_capacity(1 << 20);
                    while block.len() < (1 << 20) {
                        block.extend_from_slice(&content);
                    }
                    assert_eq!(full_bytes % block.len() as u64, 0);
                    let mut ctx = digest::Context::new(alg);
                    for _ in 0..full_bytes / block.len() as u64 {
                        ctx.update(&block);
                    }
                    ldt.eq(id, &hx(t, "md"), ctx.finish().as_ref());
                }
                other => panic!("unknown SHA test type {other}"),
            }
        }
    }
    aft.finish();
    mct.finish();
    ldt.finish();
}

#[test]
fn sha2_384() {
    sha_acvp(
        "acvp/SHA2-384-1.0/internalProjection.json",
        &digest::SHA384,
        "SHA-384",
        false,
    );
}
#[test]
fn sha2_512() {
    sha_acvp(
        "acvp/SHA2-512-1.0/internalProjection.json",
        &digest::SHA512,
        "SHA-512",
        false,
    );
}
#[test]
fn sha3_512() {
    sha_acvp(
        "acvp/SHA3-512-2.0/internalProjection.json",
        &digest::SHA3_512,
        "SHA3-512",
        true,
    );
}

// ---------------------------------------------------------------------------
// HMAC-SHA-384 / HMAC-SHA-512 (ACVP)

fn hmac_acvp(file: &str, alg: hmac::Algorithm, name: &str) {
    fips();
    let d = json(file);
    let mut t_all = Tally::new(name, LIB, "AFT", file);
    for g in groups(&d) {
        for t in tests(g) {
            let (kb, mb, macb) = (n(t, "keyLen"), n(t, "msgLen"), n(t, "macLen") as usize);
            if kb % 8 != 0 || mb % 8 != 0 || macb % 8 != 0 {
                t_all.unreachable("bit-oriented key, message or MAC length");
                continue;
            }
            let key = hmac::Key::new(alg, &hx(t, "key"));
            let tag = hmac::sign(&key, &hx(t, "msg"));
            t_all.eq(n(t, "tcId"), &hx(t, "mac"), &tag.as_ref()[..macb / 8]);
        }
    }
    t_all.finish();
}

#[test]
fn hmac_sha384() {
    hmac_acvp(
        "acvp/HMAC-SHA2-384-2.0/internalProjection.json",
        hmac::HMAC_SHA384,
        "HMAC-SHA-384",
    );
}
#[test]
fn hmac_sha512() {
    hmac_acvp(
        "acvp/HMAC-SHA2-512-2.0/internalProjection.json",
        hmac::HMAC_SHA512,
        "HMAC-SHA-512",
    );
}

// ---------------------------------------------------------------------------
// HKDF (ACVP KDA-HKDF SP 800-56C r2; RFC 5869 Appendix A)

struct Len(usize);
impl hkdf::KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

fn hkdf_derive(
    alg: hkdf::Algorithm,
    salt: &[u8],
    ikm: &[u8],
    infos: &[&[u8]],
    out_len: usize,
) -> Vec<u8> {
    let prk = hkdf::Salt::new(alg, salt).extract(ikm);
    let okm = prk.expand(infos, Len(out_len)).expect("expand length");
    let mut out = vec![0u8; out_len];
    okm.fill(&mut out).expect("fill");
    out
}

/// SP 800-56C r2 FixedInfo for pattern `uPartyInfo||vPartyInfo||l`, concatenation
/// encoding: partyId || ephemeralData (when present) for each party, then L in bits
/// as a 32-bit big-endian integer (ACVP KDA specification, fixedInfoPattern).
fn fixed_info(t: &Value, pattern: &str, l_bits: u64) -> Vec<u8> {
    let mut fi = Vec::new();
    for part in pattern.split("||") {
        match part {
            "uPartyInfo" | "vPartyInfo" => {
                let p = if part == "uPartyInfo" {
                    &t["fixedInfoPartyU"]
                } else {
                    &t["fixedInfoPartyV"]
                };
                fi.extend(hx(p, "partyId"));
                if let Some(e) = p["ephemeralData"].as_str() {
                    fi.extend(hex(e));
                }
            }
            "l" => fi.extend((l_bits as u32).to_be_bytes()),
            other => panic!("fixedInfo component {other} not implemented"),
        }
    }
    fi
}

fn hkdf_acvp(hmac_alg: &str, alg: hkdf::Algorithm, name: &str) {
    fips();
    let file = "acvp/KDA-HKDF-Sp800-56Cr2/internalProjection.json";
    let d = json(file);
    let mut single = Tally::new(name, LIB, "AFT/VAL single expansion", file);
    let mut multi = Tally::new(name, LIB, "AFT/VAL multi expansion", file);
    for g in groups(&d) {
        let (cfg, is_multi) = match (
            g.get("kdfConfiguration"),
            g.get("kdfMultiExpansionConfiguration"),
        ) {
            (Some(c), _) => (c, false),
            (_, Some(c)) => (c, true),
            _ => panic!("KDA group without configuration"),
        };
        if s(cfg, "hmacAlg") != hmac_alg {
            continue;
        }
        let hybrid = g["usesHybridSharedSecret"].as_bool().unwrap_or(false);
        for t in tests(g) {
            let id = n(t, "tcId");
            let p = if is_multi {
                &t["kdfMultiExpansionParameter"]
            } else {
                &t["kdfParameter"]
            };
            let mut ikm = hx(p, "z");
            if hybrid {
                // SP 800-56C r2 §2: Z' = Z || T
                ikm.extend(hx(p, "t"));
            }
            let salt = hx(p, "salt");
            if is_multi {
                let prk = hkdf::Salt::new(alg, &salt).extract(&ikm);
                let want = t["testPassed"].as_bool();
                let mut all_equal = true;
                for (i, (ip, dkm)) in p["iterationParameters"]
                    .as_array()
                    .expect("iterationParameters")
                    .iter()
                    .zip(t["dkms"].as_array().expect("dkms"))
                    .enumerate()
                {
                    let l = n(ip, "l") as usize / 8;
                    let info = hx(ip, "fixedInfo");
                    let infos = [info.as_slice()];
                    let okm = prk.expand(&infos, Len(l)).expect("expand");
                    let mut out = vec![0u8; l];
                    okm.fill(&mut out).expect("fill");
                    let expected = hex(dkm.as_str().expect("dkm"));
                    match want {
                        // VAL: the verdict covers all expansions of the test case.
                        Some(_) => all_equal &= out == expected,
                        None => multi.eq(format!("{id}/{i}"), &expected, &out),
                    }
                }
                if let Some(want) = want {
                    multi.check(id, all_equal == want, || {
                        format!("testPassed={want} but all DKMs equal = {all_equal}")
                    });
                }
            } else {
                assert_eq!(s(p, "fixedInputEncoding"), "concatenation");
                let l_bits = n(p, "l");
                let info = fixed_info(t, s(p, "fixedInfoPattern"), l_bits);
                let out = hkdf_derive(alg, &salt, &ikm, &[&info], l_bits as usize / 8);
                let expected = hx(t, "dkm");
                match t["testPassed"].as_bool() {
                    // VAL: the expected result says whether the supplied DKM is correct.
                    Some(want) => single.check(id, (out == expected) == want, || {
                        format!(
                            "testPassed={want} but computed {} vs supplied {}",
                            short(&out),
                            short(&expected)
                        )
                    }),
                    None => single.eq(id, &expected, &out),
                }
            }
        }
    }
    single.finish();
    multi.finish();
}

#[test]
fn hkdf_sha384_acvp() {
    hkdf_acvp("SHA2-384", hkdf::HKDF_SHA384, "HKDF-SHA-384");
}
#[test]
fn hkdf_sha512_acvp() {
    hkdf_acvp("SHA2-512", hkdf::HKDF_SHA512, "HKDF-SHA-512");
}

/// RFC 5869 Appendix A, parsed from the RFC text. These use SHA-256 and SHA-1:
/// they exercise the HKDF construction in the module, not the SHA-384/512 instances.
#[test]
fn hkdf_rfc5869() {
    fips();
    let file = "ietf/rfc5869.txt";
    let text = read_text(file);
    let lines: Vec<&str> = text.lines().collect();
    let mut tally = Tally::new("HKDF (SHA-256, SHA-1)", LIB, "RFC 5869 Appendix A", file);
    let mut i = lines
        .iter()
        .position(|l| l.starts_with("Appendix A.  Test Vectors"))
        .expect("Appendix A");
    let mut case: Vec<(String, String)> = Vec::new();
    let mut cases = Vec::new();
    while i < lines.len() {
        let l = lines[i];
        if l.starts_with("A.") && l.contains("Test Case") {
            if !case.is_empty() {
                cases.push(std::mem::take(&mut case));
            }
        } else if let Some((k, v)) = l.trim().split_once('=') {
            let k = k.trim();
            if ["Hash", "IKM", "salt", "info", "L", "PRK", "OKM"].contains(&k) {
                let mut v = v.trim().to_string();
                // continuation lines: indented hex
                while i + 1 < lines.len() {
                    // Continuation lines are indented 10 spaces and start with hex digits.
                    let raw = lines[i + 1];
                    let next = raw.trim();
                    let first = next.split_whitespace().next().unwrap_or("");
                    let hexish = raw.starts_with("          ")
                        && !first.is_empty()
                        && first.chars().all(|c| c.is_ascii_hexdigit());
                    if !hexish {
                        break;
                    }
                    v.push_str(next);
                    i += 1;
                }
                case.push((k.to_string(), v));
            }
        }
        i += 1;
    }
    if !case.is_empty() {
        cases.push(case);
    }
    assert_eq!(cases.len(), 7, "RFC 5869 has 7 test cases");
    let val = |c: &[(String, String)], k: &str| -> String {
        c.iter()
            .find(|(a, _)| a == k)
            .map(|(_, v)| v.clone())
            .unwrap_or_else(|| panic!("{k}"))
    };
    let bytes = |v: String| -> Vec<u8> {
        let v = v
            .split('(')
            .next()
            .unwrap_or("")
            .trim()
            .trim_start_matches("0x")
            .to_string();
        hex(&v)
    };
    for (idx, c) in cases.iter().enumerate() {
        let (alg, hash_len) = match val(c, "Hash").as_str() {
            "SHA-256" => (hkdf::HKDF_SHA256, 32),
            "SHA-1" => (hkdf::HKDF_SHA1_FOR_LEGACY_USE_ONLY, 20),
            h => panic!("hash {h}"),
        };
        let l: usize = val(c, "L").parse().expect("L");
        // RFC 5869 §2.2: a salt that is "not provided" is HashLen zero octets.
        let salt_text = val(c, "salt");
        let salt = if salt_text.starts_with("not provided") {
            vec![0u8; hash_len]
        } else {
            bytes(salt_text)
        };
        let out = hkdf_derive(
            alg,
            &salt,
            &bytes(val(c, "IKM")),
            &[&bytes(val(c, "info"))],
            l,
        );
        tally.eq(
            format!("Test Case {}", idx + 1),
            &bytes(val(c, "OKM")),
            &out,
        );
    }
    tally.finish();
}

// ---------------------------------------------------------------------------
// PBKDF2

/// ACVP PBKDF json-files contain only HMAC-SHA2-224 groups, which aws-lc-rs does
/// not expose. Recorded so the gap is visible in the results.
#[test]
fn pbkdf2_acvp() {
    fips();
    let file = "acvp/PBKDF-1.0/internalProjection.json";
    let d = json(file);
    let mut tally = Tally::new("PBKDF2-HMAC-SHA-384/512", LIB, "AFT", file);
    for g in groups(&d) {
        for _ in tests(g) {
            match s(g, "hmacAlg") {
                "SHA2-384" | "SHA2-512" => panic!("file now has SHA-384/512 groups; implement them"),
                _ => tally.unreachable("only HMAC-SHA2-224 groups in the json-files sample; aws-lc-rs exposes no PBKDF2-HMAC-SHA-224"),
            }
        }
    }
    tally.finish_any();
}

/// RFC 7914 §11 PBKDF2-HMAC-SHA-256 vectors (the only IETF/NIST PBKDF2 vectors
/// found for a SHA-2 hash). Exercises the PBKDF2 construction in the module.
#[test]
fn pbkdf2_rfc7914() {
    fips();
    let file = "ietf/rfc7914.txt";
    let text = read_text(file);
    let lines: Vec<&str> = text.lines().collect();
    let start = lines
        .iter()
        .position(|l| l.starts_with("11.  Test Vectors for PBKDF2"))
        .expect("§11");
    let end = lines
        .iter()
        .skip(start + 1)
        .position(|l| l.starts_with("12."))
        .map(|p| p + start + 1)
        .expect("§12");
    let mut tally = Tally::new("PBKDF2-HMAC-SHA-256", LIB, "RFC 7914 §11", file);
    let mut i = start;
    while i < end {
        if let Some(rest) = lines[i].trim().strip_prefix("PBKDF2-HMAC-SHA-256 (") {
            let mut params = rest.to_string();
            while !params.trim_end().ends_with('=') {
                i += 1;
                params.push(' ');
                params.push_str(lines[i].trim());
            }
            let get = |k: &str| -> String {
                let p = params.find(&format!("{k}=")).expect(k) + k.len() + 1;
                let v: String = params[p..]
                    .chars()
                    .take_while(|c| *c != ',' && *c != ')')
                    .collect();
                v.trim_matches('"').to_string()
            };
            let (pw, salt) = (get("P"), get("S"));
            let c: u32 = get("c").parse().expect("c");
            let dklen: usize = get("dkLen").parse().expect("dkLen");
            let (expected, next) = pqmax_kat::hex_until(&lines, i + 1, |l| {
                !l.trim().chars().all(|c| c.is_ascii_hexdigit() || c == ' ')
            });
            let mut out = vec![0u8; dklen];
            pbkdf2::derive(
                pbkdf2::PBKDF2_HMAC_SHA256,
                NonZeroU32::new(c).expect("c"),
                salt.as_bytes(),
                pw.as_bytes(),
                &mut out,
            );
            tally.eq(format!("P={pw:?} c={c}"), &expected, &out);
            i = next;
            continue;
        }
        i += 1;
    }
    tally.finish();
}

// ---------------------------------------------------------------------------
// AES-256-GCM (NIST CAVP gcmtestvectors; ACVP json-files sample is AES-128 only)

#[test]
fn aes256_gcm_cavp_encrypt() {
    fips();
    let file = "cavp/gcmEncryptExtIV256.rsp";
    let mut tally = Tally::new("AES-256-GCM", LIB, "encrypt (CAVP ExtIV)", file);
    for r in parse_cavp(&read_text(file)) {
        let h = &r.header;
        assert_eq!(h["Keylen"], "256");
        if h["IVlen"] != "96" {
            tally.unreachable("IV length != 96 bits; aws-lc-rs AES_256_GCM takes 96-bit nonces");
            continue;
        }
        if h["Taglen"] != "128" {
            tally.unreachable("tag length != 128 bits; aws-lc-rs AES_256_GCM emits 128-bit tags");
            continue;
        }
        let key = aead::LessSafeKey::new(
            aead::UnboundKey::new(&aead::AES_256_GCM, &hex(r.req("Key"))).expect("key"),
        );
        let nonce = aead::Nonce::try_assume_unique_for_key(&hex(r.req("IV"))).expect("iv");
        let mut buf = hex(r.req("PT"));
        let tag = key
            .seal_in_place_separate_tag(nonce, aead::Aad::from(hex(r.req("AAD"))), &mut buf)
            .expect("seal");
        buf.extend_from_slice(tag.as_ref());
        let mut expected = hex(r.req("CT"));
        expected.extend(hex(r.req("Tag")));
        tally.eq(format!("{}/{}", h_id(h), r.req("Count")), &expected, &buf);
    }
    tally.finish();
}

#[test]
fn aes256_gcm_cavp_decrypt() {
    fips();
    let file = "cavp/gcmDecrypt256.rsp";
    let mut tally = Tally::new("AES-256-GCM", LIB, "decrypt (CAVP)", file);
    for r in parse_cavp(&read_text(file)) {
        let h = &r.header;
        if h["IVlen"] != "96" {
            tally.unreachable("IV length != 96 bits; aws-lc-rs AES_256_GCM takes 96-bit nonces");
            continue;
        }
        if h["Taglen"] != "128" {
            tally
                .unreachable("tag length != 128 bits; aws-lc-rs AES_256_GCM verifies 128-bit tags");
            continue;
        }
        let key = aead::LessSafeKey::new(
            aead::UnboundKey::new(&aead::AES_256_GCM, &hex(r.req("Key"))).expect("key"),
        );
        let nonce = aead::Nonce::try_assume_unique_for_key(&hex(r.req("IV"))).expect("iv");
        let mut buf = hex(r.req("CT"));
        buf.extend(hex(r.req("Tag")));
        let res = key
            .open_in_place(nonce, aead::Aad::from(hex(r.req("AAD"))), &mut buf)
            .map(|p| p.to_vec());
        let case = format!("{}/{}", h_id(h), r.req("Count"));
        if r.has("FAIL") {
            tally.check(case, res.is_err(), || {
                "expected authentication failure, got plaintext".into()
            });
        } else {
            match res {
                Ok(pt) => tally.eq(case, &hex(r.req("PT")), &pt),
                Err(_) => tally.check(case, false, || {
                    "authentication failed on a valid vector".into()
                }),
            }
        }
    }
    tally.finish();
}

fn h_id(h: &std::collections::BTreeMap<String, String>) -> String {
    format!(
        "IV{}/PT{}/AAD{}/Tag{}",
        h["IVlen"], h["PTlen"], h["AADlen"], h["Taglen"]
    )
}

/// The ACVP-Server AES-GCM json-files sample holds AES-128 groups only.
#[test]
fn aes_gcm_acvp_sample() {
    fips();
    let file = "acvp/ACVP-AES-GCM-1.0/internalProjection.json";
    let d = json(file);
    let mut tally = Tally::new("AES-256-GCM", LIB, "AFT", file);
    for g in groups(&d) {
        assert_ne!(
            n(g, "keyLen"),
            256,
            "file now has AES-256 groups; implement them"
        );
        for _ in tests(g) {
            tally.unreachable("json-files sample has AES-128 groups only (not a pqmax algorithm)");
        }
    }
    tally.finish_any();
}

// ---------------------------------------------------------------------------
// ECDH P-384 / P-521 (NIST CAVP KAS ECC CDH primitive)

fn ecdh_alg(curve: &str) -> Option<(&'static agreement::Algorithm, usize)> {
    match curve {
        "P-384" => Some((&agreement::ECDH_P384, 48)),
        "P-521" => Some((&agreement::ECDH_P521, 66)),
        _ => None,
    }
}

#[test]
fn ecdh_cavp() {
    fips();
    let file = "cavp/KAS_ECC_CDH_PrimitiveTest.txt";
    let recs = parse_cavp(&read_text(file));
    for curve in ["P-384", "P-521"] {
        let (alg, flen) = ecdh_alg(curve).expect("curve");
        let mut tally = Tally::new(&format!("ECDH {curve}"), LIB, "CDH primitive (CAVP)", file);
        for r in recs
            .iter()
            .filter(|r| r.header.get("_section").map(String::as_str) == Some(curve))
        {
            let d = fit(&hex(r.req("dIUT")), flen);
            let pk = agreement::PrivateKey::from_private_key(alg, &d).expect("dIUT");
            let mut our_pub = vec![4u8];
            our_pub.extend(fit(&hex(r.req("QIUTx")), flen));
            our_pub.extend(fit(&hex(r.req("QIUTy")), flen));
            let mut peer = vec![4u8];
            peer.extend(fit(&hex(r.req("QCAVSx")), flen));
            peer.extend(fit(&hex(r.req("QCAVSy")), flen));
            let z = agreement::agree(
                &pk,
                agreement::UnparsedPublicKey::new(alg, &peer),
                (),
                |z| Ok(z.to_vec()),
            );
            let computed_pub = pk.compute_public_key().expect("public").as_ref().to_vec();
            let ok =
                z.as_deref() == Ok(&fit(&hex(r.req("ZIUT")), flen)[..]) && computed_pub == our_pub;
            tally.check(format!("COUNT={}", r.req("COUNT")), ok, || {
                format!(
                    "Z {:?} / QIUT match {}",
                    z.as_deref().map(short),
                    computed_pub == our_pub
                )
            });
        }
        tally.finish();
    }
}

/// ACVP KAS-ECC-SSC json-files sample covers K-curves only.
#[test]
fn kas_ecc_acvp_sample() {
    fips();
    let file = "acvp/KAS-ECC-SSC-Sp800-56Ar3/internalProjection.json";
    let d = json(file);
    let mut tally = Tally::new("ECDH P-384/P-521", LIB, "KAS-ECC-SSC", file);
    for g in groups(&d) {
        let curve = s(g, "domainParameterGenerationMode");
        assert!(
            ecdh_alg(curve).is_none(),
            "file now has {curve}; implement it"
        );
        for _ in tests(g) {
            tally.unreachable("json-files sample has K-233/K-283/K-409 groups only");
        }
    }
    tally.finish_any();
}

// ---------------------------------------------------------------------------
// EC public-key validation (P-384 / P-521): CAVP PKV and ACVP ECDSA keyVer.
// aws-lc-rs validates a peer point when it is used; agreement::agree is the
// public API that reaches that check.

fn point_accepted(curve: &str, qx: &[u8], qy: &[u8]) -> bool {
    let (alg, flen) = ecdh_alg(curve).expect("curve");
    let mut peer = vec![4u8];
    peer.extend(fit(qx, flen));
    peer.extend(fit(qy, flen));
    let ours = agreement::PrivateKey::generate(alg).expect("generate");
    agreement::agree(
        &ours,
        agreement::UnparsedPublicKey::new(alg, &peer),
        (),
        |_| Ok(()),
    )
    .is_ok()
}

#[test]
fn ec_public_key_validation() {
    fips();
    let file = "cavp/PKV.rsp";
    let recs = parse_cavp(&read_text(file));
    for curve in ["P-384", "P-521"] {
        let mut tally = Tally::new(
            &format!("EC {curve} public key"),
            LIB,
            "PKV (CAVP) via agreement::agree",
            file,
        );
        for (i, r) in recs
            .iter()
            .filter(|r| r.header.get("_section").map(String::as_str) == Some(curve))
            .enumerate()
        {
            let want = r.req("Result").starts_with('P');
            let got = point_accepted(curve, &hex(r.req("Qx")), &hex(r.req("Qy")));
            tally.check(format!("#{i} {}", r.req("Result")), got == want, || {
                format!("expected accept={want} got {got}")
            });
        }
        tally.finish();
    }
    let file = "acvp/ECDSA-KeyVer-FIPS186-5/internalProjection.json";
    let d = json(file);
    for curve in ["P-384", "P-521"] {
        let mut tally = Tally::new(
            &format!("EC {curve} public key"),
            LIB,
            "ECDSA keyVer (ACVP) via agreement::agree",
            file,
        );
        for g in groups(&d).iter().filter(|g| s(g, "curve") == curve) {
            for t in tests(g) {
                let want = t["testPassed"].as_bool().expect("testPassed");
                let got = point_accepted(curve, &hx(t, "qx"), &hx(t, "qy"));
                tally.check(n(t, "tcId"), got == want, || {
                    format!("expected accept={want} got {got}")
                });
            }
        }
        tally.finish();
    }
}

// ---------------------------------------------------------------------------
// ECDSA P-384/SHA-384 and P-521/SHA-512 signature verification

fn ecdsa_alg(
    curve: &str,
    hash: &str,
) -> Option<(&'static signature::EcdsaVerificationAlgorithm, usize)> {
    match (curve, hash) {
        ("P-384", "SHA-384" | "SHA2-384") => Some((&signature::ECDSA_P384_SHA384_ASN1, 48)),
        ("P-521", "SHA-512" | "SHA2-512") => Some((&signature::ECDSA_P521_SHA512_ASN1, 66)),
        _ => None,
    }
}

fn ecdsa_verify(
    curve: &str,
    hash: &str,
    msg: &[u8],
    qx: &[u8],
    qy: &[u8],
    r: &[u8],
    s_: &[u8],
) -> bool {
    let (alg, flen) = ecdsa_alg(curve, hash).expect("alg");
    let mut q = vec![4u8];
    q.extend(fit(qx, flen));
    q.extend(fit(qy, flen));
    signature::UnparsedPublicKey::new(alg, &q)
        .verify(msg, &ecdsa_der(r, s_))
        .is_ok()
}

#[test]
fn ecdsa_sigver_cavp() {
    fips();
    let file = "cavp/SigVer.rsp";
    let recs = parse_cavp(&read_text(file));
    for (sect, curve, hash) in [
        ("P-384,SHA-384", "P-384", "SHA-384"),
        ("P-521,SHA-512", "P-521", "SHA-512"),
    ] {
        let mut tally = Tally::new(
            &format!("ECDSA {curve}/{hash}"),
            LIB,
            "sigVer (CAVP 186-4)",
            file,
        );
        for (i, r) in recs
            .iter()
            .filter(|r| r.header.get("_section").map(String::as_str) == Some(sect))
            .enumerate()
        {
            let want = r.req("Result").starts_with('P');
            let got = ecdsa_verify(
                curve,
                hash,
                &hex(r.req("Msg")),
                &hex(r.req("Qx")),
                &hex(r.req("Qy")),
                &hex(r.req("R")),
                &hex(r.req("S")),
            );
            tally.check(format!("#{i} {}", r.req("Result")), got == want, || {
                format!("expected valid={want} got {got}")
            });
        }
        tally.finish();
    }
}

#[test]
fn ecdsa_sigver_acvp() {
    fips();
    let file = "acvp/ECDSA-SigVer-FIPS186-5/internalProjection.json";
    let d = json(file);
    let mut p521 = Tally::new("ECDSA P-521/SHA-512", LIB, "sigVer (ACVP FIPS 186-5)", file);
    let mut p384 = Tally::new("ECDSA P-384/SHA-384", LIB, "sigVer (ACVP FIPS 186-5)", file);
    for g in groups(&d) {
        let (curve, hash) = (s(g, "curve"), s(g, "hashAlg"));
        for t in tests(g) {
            let tally = match curve {
                "P-521" => &mut p521,
                "P-384" => &mut p384,
                _ => continue,
            };
            if ecdsa_alg(curve, hash).is_none() {
                // pqmax uses P-384 only with SHA-384 and P-521 only with SHA-512.
                tally.unreachable(match curve {
                    "P-384" => "hash other than SHA2-384 (pqmax pairs P-384 with SHA-384 only; this file has no P-384/SHA2-384 group)",
                    _ => "hash other than SHA2-512 (pqmax pairs P-521 with SHA-512 only)",
                });
                continue;
            }
            let want = t["testPassed"].as_bool().expect("testPassed");
            let got = ecdsa_verify(
                curve,
                hash,
                &hx(t, "message"),
                &hx(t, "qx"),
                &hx(t, "qy"),
                &hx(t, "r"),
                &hx(t, "s"),
            );
            tally.check(n(t, "tcId"), got == want, || {
                format!("expected valid={want} got {got}")
            });
        }
    }
    p521.finish();
    p384.finish_any();
}

// ---------------------------------------------------------------------------
// ML-KEM-1024 (ACVP FIPS 203)

#[test]
fn ml_kem_1024_acvp() {
    fips();
    let kg_file = "acvp/ML-KEM-keyGen-FIPS203/internalProjection.json";
    let mut keygen = Tally::new("ML-KEM-1024", LIB, "keyGen", kg_file);
    for g in groups(&json(kg_file))
        .iter()
        .filter(|g| s(g, "parameterSet") == "ML-KEM-1024")
    {
        for _ in tests(g) {
            keygen.unreachable("seeded key generation (d, z) is not exposed by aws-lc-rs");
        }
    }
    keygen.finish_any();

    let file = "acvp/ML-KEM-encapDecap-FIPS203/internalProjection.json";
    let d = json(file);
    let mut encaps = Tally::new("ML-KEM-1024", LIB, "encapsulation", file);
    let mut decaps_aft = Tally::new(
        "ML-KEM-1024",
        LIB,
        "decapsulation of encapsulation-AFT vectors",
        file,
    );
    let mut decaps_val = Tally::new("ML-KEM-1024", LIB, "decapsulation VAL", file);
    let mut ek_check = Tally::new(
        "ML-KEM-1024",
        LIB,
        "encapsulationKeyCheck (new + encapsulate)",
        file,
    );
    let mut dk_check = Tally::new(
        "ML-KEM-1024",
        LIB,
        "decapsulationKeyCheck (new + decapsulate)",
        file,
    );
    for g in groups(&d)
        .iter()
        .filter(|g| s(g, "parameterSet") == "ML-KEM-1024")
    {
        for t in tests(g) {
            let id = n(t, "tcId");
            match s(g, "function") {
                "encapsulation" => {
                    encaps.unreachable(
                        "deterministic encapsulation (message m) is not exposed by aws-lc-rs",
                    );
                    let dk =
                        kem::DecapsulationKey::new(&kem::ML_KEM_1024, &hx(t, "dk")).expect("dk");
                    let k = dk
                        .decapsulate(kem::Ciphertext::from(&hx(t, "c")[..]))
                        .expect("decaps");
                    decaps_aft.eq(id, &hx(t, "k"), k.as_ref());
                }
                "decapsulation" => {
                    // testPassed=false marks a modified ciphertext ("reason"); the
                    // expected k is then the implicit-rejection key (FIPS 203 §6.3),
                    // so the computed key must equal k in every case.
                    let dk =
                        kem::DecapsulationKey::new(&kem::ML_KEM_1024, &hx(t, "dk")).expect("dk");
                    let k = dk
                        .decapsulate(kem::Ciphertext::from(&hx(t, "c")[..]))
                        .expect("decaps");
                    decaps_val.eq(
                        format!("{id} ({})", s(t, "reason")),
                        &hx(t, "k"),
                        k.as_ref(),
                    );
                }
                // aws-lc-rs `new` checks only the key length (documented in kem.rs);
                // the FIPS 203 §7.2/§7.3 input checks run when the key is used.
                "encapsulationKeyCheck" => {
                    let want = t["testPassed"].as_bool().expect("testPassed");
                    let got = kem::EncapsulationKey::new(&kem::ML_KEM_1024, &hx(t, "ek"))
                        .map(|ek| ek.encapsulate().is_ok())
                        .unwrap_or(false);
                    ek_check.check(id, got == want, || {
                        format!("expected accept={want} got {got} ({})", s(t, "reason"))
                    });
                }
                "decapsulationKeyCheck" => {
                    let want = t["testPassed"].as_bool().expect("testPassed");
                    let zero_ct = vec![0u8; 1568];
                    let got = kem::DecapsulationKey::new(&kem::ML_KEM_1024, &hx(t, "dk"))
                        .map(|dk| dk.decapsulate(kem::Ciphertext::from(&zero_ct[..])).is_ok())
                        .unwrap_or(false);
                    dk_check.check(id, got == want, || {
                        format!("expected accept={want} got {got} ({})", s(t, "reason"))
                    });
                }
                other => panic!("unknown ML-KEM function {other}"),
            }
        }
    }
    encaps.finish_any();
    decaps_aft.finish();
    decaps_val.finish();
    ek_check.finish();
    dk_check.finish();
}

// ---------------------------------------------------------------------------
// ML-DSA-87 (ACVP FIPS 204). Stable aws-lc-rs API only (no `unstable`).

#[test]
fn ml_dsa_87_keygen_acvp() {
    fips();
    let file = "acvp/ML-DSA-keyGen-FIPS204/internalProjection.json";
    let mut tally = Tally::new("ML-DSA-87", LIB, "keyGen (seed)", file);
    for g in groups(&json(file))
        .iter()
        .filter(|g| s(g, "parameterSet") == "ML-DSA-87")
    {
        for t in tests(g) {
            let kp =
                signature::PqdsaKeyPair::from_seed(&signature::ML_DSA_87_SIGNING, &hx(t, "seed"))
                    .expect("seed");
            let pk_ok = kp.public_key().as_ref() == &hx(t, "pk")[..];
            let raw = kp.private_key().as_raw_bytes().expect("raw sk");
            let sk_ok = raw.as_ref() == &hx(t, "sk")[..];
            tally.check(n(t, "tcId"), pk_ok && sk_ok, || {
                format!("pk match {pk_ok}, sk match {sk_ok}")
            });
        }
    }
    tally.finish();
}

fn mldsa_reach(g: &Value) -> Result<(), &'static str> {
    if s(g, "signatureInterface") != "external" {
        return Err(if g["externalMu"].as_bool() == Some(true) {
            "external-mu interface is not exposed by aws-lc-rs"
        } else {
            "internal interface (ML-DSA.Sign_internal/Verify_internal) is not exposed by aws-lc-rs"
        });
    }
    if s(g, "preHash") != "pure" {
        return Err("HashML-DSA (pre-hash) is not exposed by aws-lc-rs");
    }
    Ok(())
}

const CTX_REJECTED: &str = "non-empty context: verify_with_context (unstable API, test-only) returned Err; the bundled AWS-LC FIPS module 4 rejects non-empty ML-DSA contexts (aws-lc-rs PqdsaVerifier docs)";

/// Verifies one ML-DSA-87 vector. Empty context: stable `UnparsedPublicKey`.
/// Non-empty context: `unstable::signature::PqdsaVerifier::verify_with_context`
/// (test crate only). `None` means the module refused the context, which is
/// recorded as not reachable and never counted as a pass.
fn mldsa_verify(t: &Value) -> Option<bool> {
    let (pk, msg, sig) = (hx(t, "pk"), hx(t, "message"), hx(t, "signature"));
    let ctx = t["context"].as_str().map(hex).unwrap_or_default();
    if ctx.is_empty() {
        return Some(
            signature::UnparsedPublicKey::new(&signature::ML_DSA_87, &pk)
                .verify(&msg, &sig)
                .is_ok(),
        );
    }
    let parsed = signature::ParsedPublicKey::new(&signature::ML_DSA_87, &pk).expect("pk");
    let verifier = signature::PqdsaVerifier::new(&parsed).expect("verifier");
    verifier
        .verify_with_context(&msg, &ctx, &sig)
        .ok()
        .map(|_| true)
}

#[test]
fn ml_dsa_87_sigver_acvp() {
    fips();
    let file = "acvp/ML-DSA-sigVer-FIPS204/internalProjection.json";
    let mut tally = Tally::new("ML-DSA-87", LIB, "sigVer", file);
    for g in groups(&json(file))
        .iter()
        .filter(|g| s(g, "parameterSet") == "ML-DSA-87")
    {
        for t in tests(g) {
            if let Err(why) = mldsa_reach(g) {
                tally.unreachable(why);
                continue;
            }
            let want = t["testPassed"].as_bool().expect("testPassed");
            let empty_ctx = t["context"].as_str().unwrap_or("").is_empty();
            match mldsa_verify(t) {
                // Empty context: accept/reject is decisive both ways.
                Some(got) if empty_ctx => tally.check(n(t, "tcId"), got == want, || {
                    format!("expected valid={want} got {got} ({})", s(t, "reason"))
                }),
                // Non-empty context accepted: must be a valid vector.
                Some(_) => tally.check(n(t, "tcId"), want, || {
                    format!("accepted an invalid signature ({})", s(t, "reason"))
                }),
                None if empty_ctx => tally.check(n(t, "tcId"), !want, || {
                    format!("rejected a valid signature ({})", s(t, "reason"))
                }),
                None => tally.unreachable(CTX_REJECTED),
            }
        }
    }
    tally.finish();
}

/// Signature generation is hedged inside aws-lc-rs (no `rnd` input, no
/// deterministic mode), so sigGen cannot be reproduced. Where the API can, the
/// expected signatures are verified instead; that is a verification result,
/// reported under its own test type.
#[test]
fn ml_dsa_87_siggen_acvp() {
    fips();
    let file = "acvp/ML-DSA-sigGen-FIPS204/internalProjection.json";
    let mut sig_gen = Tally::new("ML-DSA-87", LIB, "sigGen", file);
    let mut ver = Tally::new(
        "ML-DSA-87",
        LIB,
        "sigGen expected signatures verified",
        file,
    );
    for g in groups(&json(file))
        .iter()
        .filter(|g| s(g, "parameterSet") == "ML-DSA-87")
    {
        for t in tests(g) {
            sig_gen.unreachable(
                "signing randomness (rnd) and deterministic mode are not exposed by aws-lc-rs",
            );
            if let Err(why) = mldsa_reach(g) {
                ver.unreachable(why);
                continue;
            }
            let empty_ctx = t["context"].as_str().unwrap_or("").is_empty();
            match mldsa_verify(t) {
                Some(true) => ver.check(n(t, "tcId"), true, String::new),
                None if !empty_ctx => ver.unreachable(CTX_REJECTED),
                _ => ver.check(n(t, "tcId"), false, || "expected signature rejected".into()),
            }
        }
    }
    sig_gen.finish_any();
    ver.finish();
}
