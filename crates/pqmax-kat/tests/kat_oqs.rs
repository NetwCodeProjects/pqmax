//! Known-answer tests for the liboqs algorithms, through the safe `oqs` API
//! (liboqs-rust 7f4f8a7, bundled liboqs 0.16.0 + 11 commits @ 2966c35).
//!
//! - FrodoKEM-1344-SHAKE (salted), Classic McEliece-8192128 (non-f), HQC-5:
//!   decapsulation against the algorithm teams' NIST .rsp files; their SHA-256
//!   (computed as liboqs tests/kat_kem.c prints them) equals liboqs kats.json
//!   "all", which ties each file to this exact implementation version.
//! - ML-KEM-1024 (tests only, R24): ACVP keyGen via keypair_derand, decapsulation.
//! - SLH-DSA-SHAKE-256s (FIPS 205): ACVP sigVer, pure, external interface.
#![forbid(unsafe_code)]

use oqs::{kem, sig};
use pqmax_kat::{Tally, hex, json, read_text, sha256_hex};
use serde_json::Value;

const LIB: &str = "oqs 0.11.0 @7f4f8a7 (liboqs 0.16.0+11 @2966c35)";

/// FIPS 205 Table 2: SLH-DSA-SHAKE-256s signature length. pqmax rejects any
/// other length before calling verify (DECISIONS.md OI-3: liboqs #2587, an
/// out-of-bounds read on short signatures, is fixed only in 0.17.0).
const SLH_DSA_SHAKE_256S_SIG_LEN: usize = 29_792;

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or_else(|| panic!("field {k}"))
}
fn hx(v: &Value, k: &str) -> Vec<u8> {
    hex(s(v, k))
}
fn n(v: &Value, k: &str) -> u64 {
    v[k].as_u64().unwrap_or_else(|| panic!("field {k}"))
}
fn groups(d: &Value) -> &Vec<Value> {
    d["testGroups"].as_array().expect("testGroups")
}
fn tests(g: &Value) -> &Vec<Value> {
    g["tests"].as_array().expect("tests")
}

#[test]
fn liboqs_identity() {
    oqs::init();
    for (alg, name) in [
        (kem::Algorithm::FrodoKem1344Shake, "FrodoKEM-1344-SHAKE"),
        (
            kem::Algorithm::ClassicMcEliece8192128,
            "Classic-McEliece-8192128",
        ),
        (kem::Algorithm::Hqc5, "HQC-5"),
        (kem::Algorithm::MlKem1024, "ML-KEM-1024"),
    ] {
        let k = kem::Kem::new(alg).expect("enabled");
        assert_eq!(alg.name(), name);
        println!(
            "OQS | {} | version {} | NIST level {} | pk {} sk {} ct {} ss {} | IND-CCA {}",
            alg.name(),
            k.version(),
            k.claimed_nist_level(),
            k.length_public_key(),
            k.length_secret_key(),
            k.length_ciphertext(),
            k.length_shared_secret(),
            k.is_ind_cca()
        );
    }
    let alg = sig::Algorithm::SlhDsaPureShake256s;
    let sg = sig::Sig::new(alg).expect("enabled");
    // liboqs identifier of the FIPS 205 algorithm (round-3 SPHINCS+ was removed in 0.16.0).
    assert_eq!(alg.name(), "SLH_DSA_PURE_SHAKE_256S");
    assert_eq!(sg.length_signature(), SLH_DSA_SHAKE_256S_SIG_LEN);
    println!(
        "OQS | {} | version {} | NIST level {} | pk {} sk {} sig {} | ctx support {}",
        alg.name(),
        sg.version(),
        sg.claimed_nist_level(),
        sg.length_public_key(),
        sg.length_secret_key(),
        sg.length_signature(),
        sg.has_ctx_str_support()
    );
}

// ---------------------------------------------------------------------------
// NIST .rsp decapsulation KATs

/// One record of a NIST KEM .rsp file: (count, sk, ct, ss).
type RspEntry = (String, Vec<u8>, Vec<u8>, Vec<u8>);

/// Records of a NIST KEM .rsp file.
fn rsp_entries(text: &str) -> Vec<RspEntry> {
    let mut out = Vec::new();
    let (mut count, mut sk, mut ct) = (String::new(), Vec::new(), Vec::new());
    for line in text.lines() {
        let Some((k, v)) = line.split_once(" = ") else {
            continue;
        };
        match k {
            "count" => count = v.to_string(),
            "sk" => sk = hex(v),
            "ct" => ct = hex(v),
            "ss" => out.push((
                count.clone(),
                std::mem::take(&mut sk),
                std::mem::take(&mut ct),
                hex(v),
            )),
            _ => {}
        }
    }
    out
}

/// SHA-256 of the file body as liboqs tests/kat_kem.c prints it (header dropped,
/// first `n` entries, count/seed/pk/sk/ct/ss, blank line between entries).
fn liboqs_kat_digest(text: &str, n: usize) -> String {
    let mut entries: Vec<Vec<&str>> = Vec::new();
    for line in text.lines() {
        let line = line.trim_end_matches('\r');
        if line.starts_with("count = ") {
            entries.push(vec![line]);
        } else if let Some(e) = entries.last_mut() {
            let key = line.split(" = ").next().unwrap_or("");
            if ["seed", "pk", "sk", "ct", "ss"].contains(&key) {
                e.push(line);
            }
        }
    }
    let body: Vec<String> = entries
        .iter()
        .take(n)
        .map(|e| e.join("\n") + "\n")
        .collect();
    sha256_hex(body.join("\n").as_bytes())
}

fn rsp_decaps(alg: kem::Algorithm, name: &str, file: &str, liboqs_all: &str, liboqs_n: usize) {
    oqs::init();
    let text = read_text(file);
    let digest = liboqs_kat_digest(&text, liboqs_n);
    println!(
        "OQS | {name} | {file} | liboqs-format sha256 of first {liboqs_n} entries = {digest} | kats.json all = {liboqs_all}"
    );
    assert_eq!(
        digest, liboqs_all,
        "{file} does not match the liboqs {name} implementation version"
    );

    let k = kem::Kem::new(alg).expect("enabled");
    let mut tally = Tally::new(name, LIB, "decapsulation (NIST .rsp, safe API)", file);
    let entries = rsp_entries(&text);
    assert!(!entries.is_empty());
    for (count, sk, ct, ss) in &entries {
        let skr = k.secret_key_from_bytes(sk).expect("sk length");
        let ctr = k.ciphertext_from_bytes(ct).expect("ct length");
        let got = k.decapsulate(skr, ctr).expect("decapsulate");
        tally.eq(format!("count={count}"), ss, got.as_ref());
    }
    tally.finish();
    let mut other = Tally::new(name, LIB, "keyGen / encaps (NIST .rsp)", file);
    for _ in &entries {
        other.unreachable(
            "keypair and encaps draw from the NIST DRBG; the safe oqs API takes no DRBG seed",
        );
    }
    other.finish_any();
}

/// liboqs tests/KATs/kem/kats.json at 2966c35 (oqs-sys/liboqs in the pinned checkout).
#[test]
fn frodokem_1344_shake_rsp() {
    rsp_decaps(
        kem::Algorithm::FrodoKem1344Shake,
        "FrodoKEM-1344-SHAKE (salted)",
        "frodokem/PQCkemKAT_43088_shake.rsp",
        "68f8cc3c39c631a0b8652c6071d49aebb6cb7ec1b49ee94b24270a4b8c3e0033",
        100,
    );
}

#[test]
fn classic_mceliece_8192128_rsp() {
    rsp_decaps(
        kem::Algorithm::ClassicMcEliece8192128,
        "Classic McEliece-8192128 (non-f)",
        "mceliece/mceliece8192128-kat_kem.rsp",
        "8c6a912012c40331c1ba27509a08e725be5b25e860dcdaef75bfaa4069d8ac9f",
        10,
    );
}

#[test]
fn hqc_5_rsp() {
    rsp_decaps(
        kem::Algorithm::Hqc5,
        "HQC-256 (liboqs HQC-5, spec 2025-08-22)",
        "hqc/PQCkemKAT_7333.rsp",
        "8eda7cc337fb4c279f0c1199ececb142406735449faed24a9047b38956de7805",
        100,
    );
}

// ---------------------------------------------------------------------------
// ML-KEM-1024 via liboqs (tests only; R24 cross-check partner)

#[test]
fn ml_kem_1024_liboqs_acvp() {
    oqs::init();
    let k = kem::Kem::new(kem::Algorithm::MlKem1024).expect("enabled");
    let file = "acvp/ML-KEM-keyGen-FIPS203/internalProjection.json";
    let mut keygen = Tally::new(
        "ML-KEM-1024",
        LIB,
        "keyGen (keypair_derand, seed d+z)",
        file,
    );
    for g in groups(&json(file))
        .iter()
        .filter(|g| s(g, "parameterSet") == "ML-KEM-1024")
    {
        for t in tests(g) {
            let mut seed = hx(t, "d");
            seed.extend(hx(t, "z"));
            let seed_ref = k.keypair_seed_from_bytes(&seed).expect("seed length");
            let (pk, sk) = k.keypair_derand(seed_ref).expect("keypair_derand");
            let ok = pk.as_ref() == &hx(t, "ek")[..] && sk.as_ref() == &hx(t, "dk")[..];
            keygen.check(n(t, "tcId"), ok, || "ek/dk mismatch".into());
        }
    }
    keygen.finish();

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
    let mut checks = Tally::new(
        "ML-KEM-1024",
        LIB,
        "encapsulationKeyCheck / decapsulationKeyCheck",
        file,
    );
    for g in groups(&d)
        .iter()
        .filter(|g| s(g, "parameterSet") == "ML-KEM-1024")
    {
        for t in tests(g) {
            let id = n(t, "tcId");
            let decaps = || {
                let dk = hx(t, "dk");
                let c = hx(t, "c");
                k.decapsulate(
                    k.secret_key_from_bytes(&dk).expect("dk"),
                    k.ciphertext_from_bytes(&c).expect("c"),
                )
                .expect("decapsulate")
            };
            match s(g, "function") {
                "encapsulation" => {
                    encaps.unreachable("deterministic encapsulation (message m) is not exposed by the safe oqs API");
                    decaps_aft.eq(id, &hx(t, "k"), decaps().as_ref());
                }
                // testPassed=false marks a modified ciphertext; k is then the implicit-rejection key.
                "decapsulation" => decaps_val.eq(
                    format!("{id} ({})", s(t, "reason")),
                    &hx(t, "k"),
                    decaps().as_ref(),
                ),
                _ => checks.unreachable(
                    "the safe oqs API checks key lengths only and exposes no FIPS 203 key check",
                ),
            }
        }
    }
    encaps.finish_any();
    decaps_aft.finish();
    decaps_val.finish();
    checks.finish_any();
}

// ---------------------------------------------------------------------------
// SLH-DSA-SHAKE-256s (ACVP FIPS 205)

fn slh_reach(g: &Value) -> Result<(), &'static str> {
    if s(g, "signatureInterface") != "external" {
        return Err(
            "internal interface (slh_sign_internal/slh_verify_internal) is not exposed by oqs",
        );
    }
    if s(g, "preHash") != "pure" {
        return Err("HashSLH-DSA (pre-hash) variants are not enabled in this build");
    }
    Ok(())
}

fn slh_verify(sg: &sig::Sig, t: &Value) -> Result<bool, &'static str> {
    let signature = hx(t, "signature");
    if signature.len() != SLH_DSA_SHAKE_256S_SIG_LEN {
        return Err("length");
    }
    let pk = hx(t, "pk");
    let ctx = t["context"].as_str().map(hex).unwrap_or_default();
    let pkr = sg.public_key_from_bytes(&pk).expect("pk length");
    let sr = sg.signature_from_bytes(&signature).expect("sig length");
    Ok(sg
        .verify_with_ctx_str(&hx(t, "message"), sr, &ctx, pkr)
        .is_ok())
}

#[test]
fn slh_dsa_shake_256s_sigver_acvp() {
    oqs::init();
    let sg = sig::Sig::new(sig::Algorithm::SlhDsaPureShake256s).expect("enabled");
    let file = "acvp/SLH-DSA-sigVer-FIPS205/internalProjection.json";
    let mut tally = Tally::new("SLH-DSA-SHAKE-256s", LIB, "sigVer", file);
    let mut gate = Tally::new(
        "SLH-DSA-SHAKE-256s",
        "pqmax length gate (29,792 bytes)",
        "sigVer wrong-length signatures",
        file,
    );
    for g in groups(&json(file))
        .iter()
        .filter(|g| s(g, "parameterSet") == "SLH-DSA-SHAKE-256s")
    {
        for t in tests(g) {
            if let Err(why) = slh_reach(g) {
                tally.unreachable(why);
                continue;
            }
            let want = t["testPassed"].as_bool().expect("testPassed");
            match slh_verify(&sg, t) {
                Ok(got) => tally.check(n(t, "tcId"), got == want, || {
                    format!("expected valid={want} got {got} ({})", s(t, "reason"))
                }),
                // Rejected by our length check before liboqs is called; counted
                // separately, never as a liboqs pass.
                Err(_) => gate.check(n(t, "tcId"), !want, || {
                    "a valid vector has a wrong length".into()
                }),
            }
        }
    }
    tally.finish();
    gate.finish_any();
}

#[test]
fn slh_dsa_shake_256s_keygen_siggen_acvp() {
    oqs::init();
    let sg = sig::Sig::new(sig::Algorithm::SlhDsaPureShake256s).expect("enabled");
    let file = "acvp/SLH-DSA-keyGen-FIPS205/internalProjection.json";
    let mut keygen = Tally::new("SLH-DSA-SHAKE-256s", LIB, "keyGen", file);
    // Not a keyGen KAT: signing with the vector's sk builds authentication paths
    // from SK.seed/PK.seed, and verification under the vector's pk recomputes and
    // compares PK.root, so a pass shows this build derives the vector's root.
    let mut consistency = Tally::new(
        "SLH-DSA-SHAKE-256s",
        LIB,
        "keyGen vectors: sign(sk)/verify(pk) root consistency (not a KAT)",
        file,
    );
    for g in groups(&json(file))
        .iter()
        .filter(|g| s(g, "parameterSet") == "SLH-DSA-SHAKE-256s")
    {
        for t in tests(g) {
            keygen.unreachable(
                "seeded key generation (SK.seed, SK.prf, PK.seed) is not exposed by oqs",
            );
            let (pk, sk) = (hx(t, "pk"), hx(t, "sk"));
            let layout = sk[64..96] == hx(t, "pkSeed")[..]
                && sk[..32] == hx(t, "skSeed")[..]
                && sk[32..64] == hx(t, "skPrf")[..]
                && sk[64..] == pk[..];
            let msg = b"pqmax keyGen consistency";
            let sig_bytes = sg
                .sign(msg, sg.secret_key_from_bytes(&sk).expect("sk"))
                .expect("sign");
            let ok = layout
                && sg
                    .verify(msg, &sig_bytes, sg.public_key_from_bytes(&pk).expect("pk"))
                    .is_ok();
            consistency.check(n(t, "tcId"), ok, || {
                format!("layout {layout}; signature under vector pk rejected")
            });
        }
    }
    keygen.finish_any();
    consistency.finish();

    let file = "acvp/SLH-DSA-sigGen-FIPS205/internalProjection.json";
    let mut gen_t = Tally::new("SLH-DSA-SHAKE-256s", LIB, "sigGen", file);
    let mut ver = Tally::new(
        "SLH-DSA-SHAKE-256s",
        LIB,
        "sigGen expected signatures verified",
        file,
    );
    for g in groups(&json(file))
        .iter()
        .filter(|g| s(g, "parameterSet") == "SLH-DSA-SHAKE-256s")
    {
        for t in tests(g) {
            gen_t.unreachable(
                "signing randomness (opt_rand) and deterministic mode are not exposed by oqs",
            );
            if let Err(why) = slh_reach(g) {
                ver.unreachable(why);
                continue;
            }
            match slh_verify(&sg, t) {
                Ok(got) => ver.check(n(t, "tcId"), got, || "expected signature rejected".into()),
                Err(_) => ver.check(n(t, "tcId"), false, || {
                    "expected signature has a wrong length".into()
                }),
            }
        }
    }
    gen_t.finish_any();
    ver.finish();
}
