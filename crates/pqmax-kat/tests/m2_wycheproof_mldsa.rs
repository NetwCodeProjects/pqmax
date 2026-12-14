//! M2: Wycheproof vectors (C2SP/wycheproof @ c0cfeee0) through the shipped
//! library build, and the ML-DSA-87 two-way cross-check against liboqs.
//!
//! Wycheproof result semantics: "valid" must be accepted with the expected
//! output, "invalid" must be refused, "acceptable" may go either way but an
//! accepted result must equal the expected output. A test that pqmax's API
//! cannot reach is counted as not reachable, never as passed.
//!
//! Output: `KAT | …` lines (same format as M1) and `XCHECK | …` lines.
#![forbid(unsafe_code)]

use std::num::NonZeroU32;

use aws_lc_rs::signature::KeyPair;
use aws_lc_rs::{aead, agreement, hkdf, hmac, kem, pbkdf2, signature};
use pqmax_kat::{Tally, fit, hex, json, short};
use serde_json::Value;

const LIB: &str = "aws-lc-rs 1.20.0 fips (AWS-LC 4.3.0)";
const OQS: &str = "oqs 0.11.0 @7f4f8a7 (liboqs 0.16.0+11 @2966c35)";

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
fn opt_hx(v: &Value, k: &str) -> Vec<u8> {
    v[k].as_str().map(hex).unwrap_or_default()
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
fn result(t: &Value) -> &str {
    s(t, "result")
}
fn flags(t: &Value) -> Vec<&str> {
    t["flags"]
        .as_array()
        .map(|a| a.iter().filter_map(|f| f.as_str()).collect())
        .unwrap_or_default()
}
fn wp(name: &str) -> String {
    format!("wycheproof/{name}")
}

/// Checks a Wycheproof outcome: `got` is `Some(output)` if the library
/// accepted, `None` if it refused; `want` is the expected output.
fn judge(tally: &mut Tally, t: &Value, got: Option<Vec<u8>>, want: &[u8]) {
    let id = format!("tcId {} ({})", n(t, "tcId"), result(t));
    match (result(t), got) {
        ("valid", Some(o)) => tally.eq(id, want, &o),
        ("valid", None) => tally.check(id, false, || "valid case refused".into()),
        ("invalid", None) => tally.check(id, true, String::new),
        ("invalid", Some(o)) => tally.check(id, false, || {
            format!("invalid case accepted, output {}", short(&o))
        }),
        ("acceptable", Some(o)) => tally.eq(id, want, &o),
        ("acceptable", None) => tally.check(id, true, String::new),
        (r, _) => panic!("unknown result {r}"),
    }
}

// ---------------------------------------------------------------------------
// PBKDF2-HMAC-SHA-384 / SHA-512 (the M1 gap; must pass before M2 closes)

fn pbkdf2_file(name: &str, alg: pbkdf2::Algorithm, label: &str) {
    fips();
    let file = wp(name);
    let d = json(&file);
    let mut tally = Tally::new(
        label,
        LIB,
        "Wycheproof PbkdfTest (derive and verify)",
        &file,
    );
    for g in groups(&d) {
        for t in tests(g) {
            let iters = NonZeroU32::new(n(t, "iterationCount") as u32).expect("iterationCount > 0");
            let (pw, salt, want) = (hx(t, "password"), hx(t, "salt"), hx(t, "dk"));
            assert_eq!(want.len() as u64, n(t, "dkLen"));
            let mut out = vec![0u8; want.len()];
            pbkdf2::derive(alg, iters, &salt, &pw, &mut out);
            let verified = pbkdf2::verify(alg, iters, &salt, &pw, &want).is_ok();
            let got = if verified { Some(out) } else { None };
            judge(&mut tally, t, got, &want);
        }
    }
    tally.finish();
}

#[test]
fn wycheproof_pbkdf2_hmac_sha384() {
    pbkdf2_file(
        "pbkdf2_hmacsha384_test.json",
        pbkdf2::PBKDF2_HMAC_SHA384,
        "PBKDF2-HMAC-SHA-384",
    );
}

#[test]
fn wycheproof_pbkdf2_hmac_sha512() {
    pbkdf2_file(
        "pbkdf2_hmacsha512_test.json",
        pbkdf2::PBKDF2_HMAC_SHA512,
        "PBKDF2-HMAC-SHA-512",
    );
}

// ---------------------------------------------------------------------------
// AES-256-GCM

#[test]
fn wycheproof_aes_256_gcm() {
    fips();
    let file = wp("aes_gcm_test.json");
    let d = json(&file);
    let mut seal = Tally::new(
        "AES-256-GCM",
        LIB,
        "Wycheproof AeadTest seal (96-bit IV)",
        &file,
    );
    let mut open = Tally::new(
        "AES-256-GCM",
        LIB,
        "Wycheproof AeadTest open (96-bit IV)",
        &file,
    );
    for g in groups(&d) {
        let (ks, ivs, ts) = (n(g, "keySize"), n(g, "ivSize"), n(g, "tagSize"));
        for t in tests(g) {
            if ks != 256 {
                seal.unreachable("AES-128/192 keys are not a pqmax algorithm");
                open.unreachable("AES-128/192 keys are not a pqmax algorithm");
                continue;
            }
            if ivs != 96 || ts != 128 {
                seal.unreachable("IV length != 96 bits: aws-lc-rs AES_256_GCM takes 96-bit nonces (pqmax uses 96-bit nonces)");
                open.unreachable("IV length != 96 bits: aws-lc-rs AES_256_GCM takes 96-bit nonces (pqmax uses 96-bit nonces)");
                continue;
            }
            let key = aead::LessSafeKey::new(
                aead::UnboundKey::new(&aead::AES_256_GCM, &hx(t, "key")).expect("key"),
            );
            let iv: [u8; 12] = hx(t, "iv").try_into().expect("96-bit iv");
            let (aad, msg, ct, tag) = (hx(t, "aad"), hx(t, "msg"), hx(t, "ct"), hx(t, "tag"));
            let mut want = ct.clone();
            want.extend_from_slice(&tag);
            if result(t) == "valid" {
                let mut buf = msg.clone();
                let got = key
                    .seal_in_place_append_tag(
                        aead::Nonce::assume_unique_for_key(iv),
                        aead::Aad::from(&aad[..]),
                        &mut buf,
                    )
                    .ok()
                    .map(|_| buf);
                judge(&mut seal, t, got, &want);
            }
            let mut buf = want.clone();
            let got = key
                .open_in_place(
                    aead::Nonce::assume_unique_for_key(iv),
                    aead::Aad::from(&aad[..]),
                    &mut buf,
                )
                .ok()
                .map(|p| p.to_vec());
            judge(&mut open, t, got, &msg);
        }
    }
    seal.finish();
    open.finish();
}

// ---------------------------------------------------------------------------
// HMAC-SHA-384 / SHA-512

fn hmac_file(name: &str, alg: hmac::Algorithm, label: &str, full: u64) {
    fips();
    let file = wp(name);
    let d = json(&file);
    let mut tally = Tally::new(
        label,
        LIB,
        "Wycheproof MacTest (sign; verify for full-length tags)",
        &file,
    );
    for g in groups(&d) {
        let tag_bytes = (n(g, "tagSize") / 8) as usize;
        for t in tests(g) {
            let key = hmac::Key::new(alg, &hx(t, "key"));
            let (msg, want) = (hx(t, "msg"), hx(t, "tag"));
            let computed = hmac::sign(&key, &msg);
            let truncated = &computed.as_ref()[..tag_bytes];
            let accepted = if n(g, "tagSize") == full {
                let v = hmac::verify(&key, &msg, &want).is_ok();
                assert_eq!(v, truncated == &want[..], "hmac::verify agrees with sign");
                v
            } else {
                // Truncated tags: pqmax always uses the full tag; the computation is still checked.
                truncated == &want[..]
            };
            judge(
                &mut tally,
                t,
                if accepted {
                    Some(truncated.to_vec())
                } else {
                    None
                },
                &want,
            );
        }
    }
    tally.finish();
}

#[test]
fn wycheproof_hmac_sha384() {
    hmac_file(
        "hmac_sha384_test.json",
        hmac::HMAC_SHA384,
        "HMAC-SHA-384",
        384,
    );
}

#[test]
fn wycheproof_hmac_sha512() {
    hmac_file(
        "hmac_sha512_test.json",
        hmac::HMAC_SHA512,
        "HMAC-SHA-512",
        512,
    );
}

// ---------------------------------------------------------------------------
// HKDF-SHA-384 / SHA-512

struct Len(usize);
impl hkdf::KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

fn hkdf_file(name: &str, alg: hkdf::Algorithm, label: &str) {
    fips();
    let file = wp(name);
    let d = json(&file);
    let mut tally = Tally::new(label, LIB, "Wycheproof HkdfTest (extract + expand)", &file);
    for g in groups(&d) {
        for t in tests(g) {
            let (ikm, salt, info, want) =
                (hx(t, "ikm"), hx(t, "salt"), hx(t, "info"), hx(t, "okm"));
            let size = n(t, "size") as usize;
            let prk = hkdf::Salt::new(alg, &salt).extract(&ikm);
            let infos = [&info[..]];
            let got = prk.expand(&infos, Len(size)).ok().and_then(|okm| {
                let mut out = vec![0u8; size];
                okm.fill(&mut out).ok().map(|_| out)
            });
            judge(&mut tally, t, got, &want);
        }
    }
    tally.finish();
}

#[test]
fn wycheproof_hkdf_sha384() {
    hkdf_file("hkdf_sha384_test.json", hkdf::HKDF_SHA384, "HKDF-SHA-384");
}

#[test]
fn wycheproof_hkdf_sha512() {
    hkdf_file("hkdf_sha512_test.json", hkdf::HKDF_SHA512, "HKDF-SHA-512");
}

// ---------------------------------------------------------------------------
// ECDH P-384 / P-521

fn ecdh_file(
    name: &str,
    alg: &'static agreement::Algorithm,
    scalar_len: usize,
    label: &str,
    asn: bool,
) {
    fips();
    let file = wp(name);
    let d = json(&file);
    let kind = if asn {
        "Wycheproof EcdhTest (X.509 DER public keys)"
    } else {
        "Wycheproof EcdhEcpointTest (raw SEC1 points)"
    };
    let mut tally = Tally::new(label, LIB, kind, &file);
    for g in groups(&d) {
        for t in tests(g) {
            if asn {
                tally.unreachable("public key as X.509 SubjectPublicKeyInfo DER: pqmax keys hold raw uncompressed SEC1 points only");
                continue;
            }
            let private = fit(&hx(t, "private"), scalar_len);
            let ours = agreement::PrivateKey::from_private_key(alg, &private).expect("private key");
            let public = hx(t, "public");
            let got = agreement::agree(
                &ours,
                agreement::UnparsedPublicKey::new(alg, &public),
                (),
                |z| Ok(z.to_vec()),
            )
            .ok();
            judge(&mut tally, t, got, &hx(t, "shared"));
        }
    }
    if asn {
        tally.finish_any()
    } else {
        tally.finish()
    }
}

#[test]
fn wycheproof_ecdh_p384() {
    ecdh_file(
        "ecdh_secp384r1_ecpoint_test.json",
        &agreement::ECDH_P384,
        48,
        "ECDH P-384",
        false,
    );
    ecdh_file(
        "ecdh_secp384r1_test.json",
        &agreement::ECDH_P384,
        48,
        "ECDH P-384",
        true,
    );
}

#[test]
fn wycheproof_ecdh_p521() {
    ecdh_file(
        "ecdh_secp521r1_ecpoint_test.json",
        &agreement::ECDH_P521,
        66,
        "ECDH P-521",
        false,
    );
    ecdh_file(
        "ecdh_secp521r1_test.json",
        &agreement::ECDH_P521,
        66,
        "ECDH P-521",
        true,
    );
}

// ---------------------------------------------------------------------------
// ECDSA P-384/SHA-384, P-521/SHA-512 (verification)

fn ecdsa_file(
    name: &str,
    alg: &'static signature::EcdsaVerificationAlgorithm,
    label: &str,
    p1363: bool,
) {
    fips();
    let file = wp(name);
    let d = json(&file);
    let kind = if p1363 {
        "Wycheproof EcdsaP1363Verify (fixed r||s)"
    } else {
        "Wycheproof EcdsaVerify (DER signatures)"
    };
    let mut tally = Tally::new(label, LIB, kind, &file);
    for g in groups(&d) {
        let pk = hex(s(&g["publicKey"], "uncompressed"));
        for t in tests(g) {
            if !p1363 {
                tally.unreachable(
                    "DER-encoded signatures: pqmax signature blocks use the fixed r||s encoding",
                );
                continue;
            }
            let ok = signature::UnparsedPublicKey::new(alg, &pk)
                .verify(&hx(t, "msg"), &hx(t, "sig"))
                .is_ok();
            judge(&mut tally, t, if ok { Some(vec![1]) } else { None }, &[1]);
        }
    }
    if p1363 {
        tally.finish()
    } else {
        tally.finish_any()
    }
}

#[test]
fn wycheproof_ecdsa_p384_sha384() {
    ecdsa_file(
        "ecdsa_secp384r1_sha384_p1363_test.json",
        &signature::ECDSA_P384_SHA384_FIXED,
        "ECDSA P-384/SHA-384",
        true,
    );
    ecdsa_file(
        "ecdsa_secp384r1_sha384_test.json",
        &signature::ECDSA_P384_SHA384_ASN1,
        "ECDSA P-384/SHA-384",
        false,
    );
}

#[test]
fn wycheproof_ecdsa_p521_sha512() {
    ecdsa_file(
        "ecdsa_secp521r1_sha512_p1363_test.json",
        &signature::ECDSA_P521_SHA512_FIXED,
        "ECDSA P-521/SHA-512",
        true,
    );
    ecdsa_file(
        "ecdsa_secp521r1_sha512_test.json",
        &signature::ECDSA_P521_SHA512_ASN1,
        "ECDSA P-521/SHA-512",
        false,
    );
}

// ---------------------------------------------------------------------------
// ML-KEM-1024

/// mlkem_1024_test.json gives the keygen seed (d ‖ z), not dk. aws-lc-rs has no
/// seeded keygen, so dk is derived by liboqs `keypair_derand`; the derived ek
/// must equal the vector's ek before aws-lc-rs decapsulates with that dk.
#[test]
fn wycheproof_ml_kem_1024_decaps() {
    fips();
    oqs::init();
    let k = oqs::kem::Kem::new(oqs::kem::Algorithm::MlKem1024).expect("enabled");
    let file = wp("mlkem_1024_test.json");
    let d = json(&file);
    let mut decaps = Tally::new(
        "ML-KEM-1024",
        LIB,
        "Wycheproof MLKEMTest decapsulation (dk from the vector seed via liboqs keypair_derand; ek must match)",
        &file,
    );
    let mut keygen = Tally::new(
        "ML-KEM-1024",
        OQS,
        "Wycheproof MLKEMTest keyGen (seed d+z -> ek)",
        &file,
    );
    for g in groups(&d) {
        for t in tests(g) {
            let seed = hx(t, "seed");
            let Some(seed_ref) = k.keypair_seed_from_bytes(&seed) else {
                // "Private key too long/short": a seed-length check of keygen, which aws-lc-rs does not expose.
                assert_eq!(result(t), "invalid");
                decaps.unreachable(
                    "seed of the wrong length: seeded key generation is not exposed by aws-lc-rs",
                );
                keygen.check(
                    format!("tcId {} (invalid seed length refused)", n(t, "tcId")),
                    true,
                    String::new,
                );
                continue;
            };
            let (ek, dk) = k.keypair_derand(seed_ref).expect("keypair_derand");
            keygen.eq(format!("tcId {}", n(t, "tcId")), &hx(t, "ek"), ek.as_ref());
            let dkey = kem::DecapsulationKey::new(&kem::ML_KEM_1024, dk.as_ref()).expect("dk");
            let got = dkey
                .decapsulate(kem::Ciphertext::from(&hx(t, "c")[..]))
                .ok()
                .map(|s| s.as_ref().to_vec());
            judge(&mut decaps, t, got, &hx(t, "K"));
        }
    }
    keygen.finish();
    decaps.finish();
}

#[test]
fn wycheproof_ml_kem_1024_encaps_key_check_and_semi_expanded_decaps() {
    fips();
    let file = wp("mlkem_1024_encaps_test.json");
    let d = json(&file);
    let mut ek_check = Tally::new(
        "ML-KEM-1024",
        LIB,
        "Wycheproof MLKEMEncapsTest encapsulation-key check (new + encapsulate)",
        &file,
    );
    let mut encaps = Tally::new(
        "ML-KEM-1024",
        LIB,
        "Wycheproof MLKEMEncapsTest deterministic encapsulation",
        &file,
    );
    for g in groups(&d) {
        for t in tests(g) {
            encaps
                .unreachable("deterministic encapsulation (message m) is not exposed by aws-lc-rs");
            let ok = kem::EncapsulationKey::new(&kem::ML_KEM_1024, &hx(t, "ek"))
                .map(|ek| ek.encapsulate().is_ok())
                .unwrap_or(false);
            judge(
                &mut ek_check,
                t,
                if ok { Some(vec![1]) } else { None },
                &[1],
            );
        }
    }
    ek_check.finish();
    encaps.finish_any();

    let file = wp("mlkem_1024_keygen_seed_test.json");
    let mut kg = Tally::new("ML-KEM-1024", LIB, "Wycheproof MLKEMKeyGen (seed)", &file);
    for g in groups(&json(&file)) {
        for _ in tests(g) {
            kg.unreachable("seeded key generation is not exposed by aws-lc-rs (liboqs keyGen is checked via mlkem_1024_test.json)");
        }
    }
    kg.finish_any();

    let file = wp("mlkem_1024_semi_expanded_decaps_test.json");
    let mut dec = Tally::new(
        "ML-KEM-1024",
        LIB,
        "Wycheproof MLKEMDecapsValidationTest (dk checks on use + decapsulation)",
        &file,
    );
    for g in groups(&json(&file)) {
        for t in tests(g) {
            let got = kem::DecapsulationKey::new(&kem::ML_KEM_1024, &hx(t, "dk"))
                .ok()
                .and_then(|dk| dk.decapsulate(kem::Ciphertext::from(&hx(t, "c")[..])).ok())
                .map(|s| s.as_ref().to_vec());
            // Invalid cases carry no K: the key or ciphertext must be refused.
            judge(&mut dec, t, got, &opt_hx(t, "K"));
        }
    }
    dec.finish();
}

// ---------------------------------------------------------------------------
// ML-DSA-87 (stable aws-lc-rs API: pure ML-DSA, empty context)

const CTX: &str = "non-empty context: pqmax signs and verifies with the empty context only; the stable aws-lc-rs API has no context parameter";
const INTERNAL: &str = "internal interface (Sign_internal / mu) is not exposed by aws-lc-rs";

fn mldsa_verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    signature::UnparsedPublicKey::new(&signature::ML_DSA_87, pk)
        .verify(msg, sig)
        .is_ok()
}

#[test]
fn wycheproof_ml_dsa_87_verify() {
    fips();
    let file = wp("mldsa_87_verify_test.json");
    let d = json(&file);
    let mut tally = Tally::new(
        "ML-DSA-87",
        LIB,
        "Wycheproof MlDsaVerify (empty context)",
        &file,
    );
    for g in groups(&d) {
        let pk = hx(g, "publicKey");
        for t in tests(g) {
            if !opt_hx(t, "ctx").is_empty() || flags(t).contains(&"InvalidContext") {
                tally.unreachable(CTX);
                continue;
            }
            let ok = mldsa_verify(&pk, &hx(t, "msg"), &hx(t, "sig"));
            judge(&mut tally, t, if ok { Some(vec![1]) } else { None }, &[1]);
        }
    }
    tally.finish();
}

#[test]
fn wycheproof_ml_dsa_87_sign_files() {
    fips();
    // Seeded files: keyGen from the 32-byte seed (pqmax's path), and the expected signatures verified.
    let file = wp("mldsa_87_sign_seed_test.json");
    let d = json(&file);
    let mut kg = Tally::new(
        "ML-DSA-87",
        LIB,
        "Wycheproof MlDsaSign keyGen from seed (from_seed -> pk), one case per key group",
        &file,
    );
    let mut ver = Tally::new(
        "ML-DSA-87",
        LIB,
        "Wycheproof MlDsaSign expected signatures verified (empty context)",
        &file,
    );
    let mut sign = Tally::new(
        "ML-DSA-87",
        LIB,
        "Wycheproof MlDsaSign deterministic signing",
        &file,
    );
    for (gi, g) in groups(&d).iter().enumerate() {
        let seed = opt_hx(g, "privateSeed");
        let kp = signature::PqdsaKeyPair::from_seed(&signature::ML_DSA_87_SIGNING, &seed);
        let pk = opt_hx(g, "publicKey");
        let bad_len = tests(g)
            .iter()
            .all(|t| flags(t).contains(&"IncorrectPrivateKeyLength"));
        if bad_len {
            kg.check(
                format!("group {gi} (seed of {} bytes refused)", seed.len()),
                kp.is_err(),
                || "wrong-length seed accepted".into(),
            );
        } else {
            kg.eq(
                format!("group {gi}"),
                &pk,
                kp.as_ref().expect("valid seed").public_key().as_ref(),
            );
        }
        for t in tests(g) {
            let fl = flags(t);
            if fl.contains(&"IncorrectPrivateKeyLength") {
                assert!(
                    bad_len,
                    "wrong-length seed test in a group with a valid seed"
                );
                continue;
            }
            sign.unreachable("signing randomness (rnd) / deterministic mode is not exposed by aws-lc-rs (hedged signing only)");
            if !opt_hx(t, "ctx").is_empty() || fl.contains(&"InvalidContext") {
                ver.unreachable(CTX);
                continue;
            }
            if fl.contains(&"Internal") {
                ver.unreachable(INTERNAL);
                continue;
            }
            let ok = mldsa_verify(&pk, &hx(t, "msg"), &hx(t, "sig"));
            judge(&mut ver, t, if ok { Some(vec![1]) } else { None }, &[1]);
        }
    }
    kg.finish();
    ver.finish();
    sign.finish_any();

    // Expanded-key file: pqmax stores seeds, so only the expected signatures are reachable.
    let file = wp("mldsa_87_sign_noseed_test.json");
    let d = json(&file);
    let mut ver = Tally::new(
        "ML-DSA-87",
        LIB,
        "Wycheproof MlDsaSign (expanded key) expected signatures verified (empty context)",
        &file,
    );
    for g in groups(&d) {
        let pk = opt_hx(g, "publicKey");
        for t in tests(g) {
            let fl = flags(t);
            if fl.contains(&"IncorrectPrivateKeyLength") || fl.contains(&"InvalidPrivateKey") {
                ver.unreachable("expanded private-key checks: pqmax keeps the 32-byte seed, never an expanded key");
                continue;
            }
            if !opt_hx(t, "ctx").is_empty() || fl.contains(&"InvalidContext") {
                ver.unreachable(CTX);
                continue;
            }
            if fl.contains(&"Internal") {
                ver.unreachable(INTERNAL);
                continue;
            }
            let ok = mldsa_verify(&pk, &hx(t, "msg"), &hx(t, "sig"));
            judge(&mut ver, t, if ok { Some(vec![1]) } else { None }, &[1]);
        }
    }
    ver.finish();
}

// ---------------------------------------------------------------------------
// ML-DSA-87 two-way cross-check (not a KAT): aws-lc-rs <-> liboqs, empty context

const XCHECK_PAIRS: usize = 100;
/// FIPS 204 Table 2: ML-DSA-87 signature length.
const MLDSA87_SIG_LEN: usize = 4627;

fn rand_bytes(n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    aws_lc_rs::rand::fill(&mut v).expect("rng");
    v
}

fn rand_below(n: usize) -> usize {
    let b = rand_bytes(8);
    (u64::from_le_bytes(b.try_into().unwrap()) % n as u64) as usize
}

/// Message for pair `i`: empty, 1 MiB, 65,537 bytes, then random lengths up to 4,096.
fn message(i: usize) -> Vec<u8> {
    match i {
        0 => Vec::new(),
        1 => rand_bytes(1 << 20),
        2 => rand_bytes(65_537),
        _ => rand_bytes(1 + rand_below(4096)),
    }
}

fn flip_random_bit(b: &[u8]) -> (Vec<u8>, usize) {
    let mut v = b.to_vec();
    let bit = rand_below(v.len() * 8);
    v[bit / 8] ^= 1 << (bit % 8);
    (v, bit)
}

#[derive(Default)]
struct X {
    pairs: usize,
    verified: usize,
    flipped_sig_rejected: usize,
    flipped_msg_rejected: usize,
    failures: Vec<String>,
}

impl X {
    fn ok(&mut self, cond: bool, what: impl FnOnce() -> String) -> bool {
        if !cond {
            self.failures.push(what());
        }
        cond
    }
    fn report(&self, direction: &str) {
        for f in &self.failures {
            println!("FAIL | ML-DSA-87 cross-check | {direction} | {f}");
        }
        println!(
            "XCHECK | ML-DSA-87 | {direction} | empty context | {} key/message pairs (incl. empty, 1 MiB, 65,537-byte messages) | verified {} | bit-flipped signature rejected {} | bit-flipped message rejected {} | failures {} | cross-check, not a KAT",
            self.pairs,
            self.verified,
            self.flipped_sig_rejected,
            self.flipped_msg_rejected,
            self.failures.len()
        );
        assert!(
            self.failures.is_empty(),
            "ML-DSA-87 cross-check {direction}: {} failure(s)",
            self.failures.len()
        );
        assert_eq!(self.pairs, XCHECK_PAIRS);
        assert_eq!(self.verified, XCHECK_PAIRS);
        assert_eq!(self.flipped_sig_rejected, XCHECK_PAIRS);
        assert_eq!(self.flipped_msg_rejected, XCHECK_PAIRS);
    }
}

#[test]
fn ml_dsa_87_cross_check_aws_lc_rs_signs_liboqs_verifies() {
    fips();
    oqs::init();
    let oq = oqs::sig::Sig::new(oqs::sig::Algorithm::MlDsa87).expect("ML-DSA-87 enabled");
    let mut x = X::default();
    for i in 0..XCHECK_PAIRS {
        // pqmax's own key path: a random 32-byte seed through from_seed.
        let kp = signature::PqdsaKeyPair::from_seed(&signature::ML_DSA_87_SIGNING, &rand_bytes(32))
            .expect("keygen");
        let msg = message(i);
        let mut sig = vec![0u8; MLDSA87_SIG_LEN];
        let used = kp.sign(&msg, &mut sig).expect("aws-lc-rs sign");
        sig.truncate(used);
        x.pairs += 1;
        let pk = oq
            .public_key_from_bytes(kp.public_key().as_ref())
            .expect("pk length");
        let sg = oq.signature_from_bytes(&sig).expect("sig length");
        let plain = oq.verify(&msg, sg, pk).is_ok();
        let ctx = oq.verify_with_ctx_str(&msg, sg, &[], pk).is_ok();
        if x.ok(plain && ctx, || {
            format!(
                "pair {i} ({} bytes): liboqs verify {plain}, verify_with_ctx_str(empty) {ctx}",
                msg.len()
            )
        }) {
            x.verified += 1;
        }
        let (bad, bit) = flip_random_bit(&sig);
        let r = oq
            .verify(&msg, oq.signature_from_bytes(&bad).expect("len"), pk)
            .is_err();
        if x.ok(r, || {
            format!("pair {i}: signature with bit {bit} flipped was accepted by liboqs")
        }) {
            x.flipped_sig_rejected += 1;
        }
        let mut m2 = msg.clone();
        if m2.is_empty() {
            m2.push(0);
        } else {
            m2 = flip_random_bit(&msg).0;
        }
        let r = oq.verify(&m2, sg, pk).is_err();
        if x.ok(r, || {
            format!("pair {i}: modified message accepted by liboqs")
        }) {
            x.flipped_msg_rejected += 1;
        }
    }
    x.report("aws-lc-rs signs -> liboqs verifies");
}

#[test]
fn ml_dsa_87_cross_check_liboqs_signs_aws_lc_rs_verifies() {
    fips();
    oqs::init();
    let oq = oqs::sig::Sig::new(oqs::sig::Algorithm::MlDsa87).expect("ML-DSA-87 enabled");
    let mut x = X::default();
    for i in 0..XCHECK_PAIRS {
        let (pk, sk) = oq.keypair().expect("liboqs keypair");
        let msg = message(i);
        // Alternate the plain API and the explicit empty-context API.
        let sig = if i % 2 == 0 {
            oq.sign(&msg, &sk)
        } else {
            oq.sign_with_ctx_str(&msg, &[], &sk)
        }
        .expect("liboqs sign");
        x.pairs += 1;
        let ok = mldsa_verify(pk.as_ref(), &msg, sig.as_ref());
        if x.ok(ok, || {
            format!(
                "pair {i} ({} bytes): aws-lc-rs refused a liboqs signature",
                msg.len()
            )
        }) {
            x.verified += 1;
        }
        let (bad, bit) = flip_random_bit(sig.as_ref());
        if x.ok(!mldsa_verify(pk.as_ref(), &msg, &bad), || {
            format!("pair {i}: signature with bit {bit} flipped was accepted by aws-lc-rs")
        }) {
            x.flipped_sig_rejected += 1;
        }
        let m2 = if msg.is_empty() {
            vec![0]
        } else {
            flip_random_bit(&msg).0
        };
        if x.ok(!mldsa_verify(pk.as_ref(), &m2, sig.as_ref()), || {
            format!("pair {i}: modified message accepted by aws-lc-rs")
        }) {
            x.flipped_msg_rejected += 1;
        }
    }
    x.report("liboqs signs -> aws-lc-rs verifies");
}
