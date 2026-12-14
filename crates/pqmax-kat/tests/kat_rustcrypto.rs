//! Known-answer tests for the RustCrypto and tiny-keccak primitives pqmax uses:
//! Serpent-256 (NESSIE), XChaCha20, HChaCha20 and AEAD_XChaCha20_Poly1305
//! (draft-irtf-cfrg-xchacha-03), Argon2 (RFC 9106 §5), KMAC (SP 800-185 samples,
//! ACVP), and RustCrypto ml-kem (ACVP; tests-only cross-check partner).
#![forbid(unsafe_code)]

use pqmax_kat::{Tally, hex, hex_until, is_page_furniture, json, read_text};
use serde_json::Value;

const SERPENT: &str = "serpent 0.6.0";
const CHACHA: &str = "chacha20 0.10.2 / chacha20poly1305 0.11.0";
const ARGON2: &str = "argon2 0.6.0";
const KECCAK: &str = "tiny-keccak 2.0.2 (kmac)";
const MLKEM: &str = "ml-kem 0.3.8 (RustCrypto, tests only)";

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

// ---------------------------------------------------------------------------
// Serpent-256 (NESSIE Serpent-256-128.verified.test-vectors)

mod serpent_kat {
    use serpent::Serpent;
    use serpent::cipher::{Block, BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};

    pub fn enc(c: &Serpent, x: &[u8]) -> Vec<u8> {
        let mut b: Block<Serpent> = Default::default();
        b.copy_from_slice(x);
        c.encrypt_block(&mut b);
        b.to_vec()
    }
    pub fn dec(c: &Serpent, x: &[u8]) -> Vec<u8> {
        let mut b: Block<Serpent> = Default::default();
        b.copy_from_slice(x);
        c.decrypt_block(&mut b);
        b.to_vec()
    }
    pub fn new(key: &[u8]) -> Serpent {
        Serpent::new_from_slice(key).expect("key length")
    }
}

/// NESSIE entries: (label, fields in file order).
fn nessie_entries(text: &str) -> Vec<(String, Vec<(String, String)>)> {
    let mut out: Vec<(String, Vec<(String, String)>)> = Vec::new();
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with("Set ") && t.contains("vector#") {
            out.push((t.trim_end_matches(':').to_string(), Vec::new()));
        } else if let Some((_, fields)) = out.last_mut() {
            if let Some((k, v)) = t.split_once('=') {
                fields.push((k.trim().to_string(), v.trim().to_string()));
            } else if !t.is_empty() && t.chars().all(|c| c.is_ascii_hexdigit()) {
                if let Some(last) = fields.last_mut() {
                    last.1.push_str(t); // key continuation line
                }
            }
        }
    }
    out
}

#[test]
fn serpent_256_nessie() {
    let file = "serpent/Serpent-256-128.verified.test-vectors";
    let mut tally = Tally::new(
        "Serpent-256",
        SERPENT,
        "NESSIE encrypt/decrypt/iterated",
        file,
    );
    let entries = nessie_entries(&read_text(file));
    assert!(
        entries.len() > 1000,
        "parsed {} NESSIE entries",
        entries.len()
    );
    for (label, f) in &entries {
        let get = |k: &str| f.iter().find(|(a, _)| a == k).map(|(_, v)| hex(v));
        let key = get("key").expect("key");
        assert_eq!(key.len(), 32, "{label}");
        let c = serpent_kat::new(&key);
        let mut ok = true;
        let mut why = Vec::new();
        let (plain, cipher) = (get("plain").expect("plain"), get("cipher").expect("cipher"));
        if serpent_kat::enc(&c, &plain) != cipher {
            ok = false;
            why.push("E(plain) != cipher");
        }
        if serpent_kat::dec(&c, &cipher) != plain {
            ok = false;
            why.push("D(cipher) != plain");
        }
        if let Some(d) = get("decrypted") {
            ok &= serpent_kat::dec(&c, &cipher) == d;
        }
        if let Some(e) = get("encrypted") {
            ok &= serpent_kat::enc(&c, &plain) == e;
        }
        for (k, v) in f {
            if let Some(times) = k
                .strip_prefix("Iterated ")
                .and_then(|r| r.strip_suffix(" times"))
            {
                let times: u32 = times.parse().expect("iteration count");
                let mut x = plain.clone();
                for _ in 0..times {
                    x = serpent_kat::enc(&c, &x);
                }
                if x != hex(v) {
                    ok = false;
                    why.push("iterated encryption mismatch");
                }
            }
        }
        tally.check(label, ok, || why.join(", "));
    }
    tally.finish();
}

/// Construction check, not a KAT: Serpent-256-CTR with RustCrypto `ctr`
/// (Ctr128BE) must produce keystream block j = Serpent_K(i64 || j64) for the
/// SPEC §6.5 counter block (64-bit chunk index ‖ 64-bit block counter). The
/// block cipher itself is covered by the NESSIE vectors above.
///
/// serpent 0.6.0 declares `KeySize = U16`; only `new_from_slice` takes 16-32
/// bytes. `Ctr128BE::<Serpent>::new(key, iv)` would therefore be Serpent-128.
/// The 256-bit cipher must be built with `new_from_slice` and wrapped with
/// `InnerIvInit` (DECISIONS.md, M3 rule), as done here.
#[test]
fn serpent_ctr_construction() {
    use ctr::cipher::{InnerIvInit, KeyIvInit, StreamCipher};
    let file = "serpent/Serpent-256-128.verified.test-vectors";
    let mut tally = Tally::new(
        "Serpent-256-CTR",
        "ctr 0.10.1 + serpent 0.6.0",
        "construction check vs Serpent ECB (not a KAT)",
        file,
    );
    let key: Vec<u8> = (0u8..32).collect();
    let c = serpent_kat::new(&key);
    for chunk in [0u64, 1, 0x0102_0304_0506_0708, u64::MAX] {
        let mut iv = [0u8; 16];
        iv[..8].copy_from_slice(&chunk.to_be_bytes());
        let mut ks = vec![0u8; 16 * 5];
        let core = ctr::CtrCore::<serpent::Serpent, ctr::flavors::Ctr128BE>::inner_iv_slice_init(
            serpent_kat::new(&key),
            &iv,
        )
        .expect("iv");
        let mut ctr = ctr::Ctr128BE::<serpent::Serpent>::from_core(core);
        ctr.apply_keystream(&mut ks);
        let mut ok = true;
        for j in 0u64..5 {
            let mut block = [0u8; 16];
            block[..8].copy_from_slice(&chunk.to_be_bytes());
            block[8..].copy_from_slice(&j.to_be_bytes());
            ok &= ks[j as usize * 16..(j as usize + 1) * 16] == serpent_kat::enc(&c, &block)[..];
        }
        tally.check(format!("chunk index {chunk:#x}"), ok, || {
            "keystream != Serpent(counter block)".into()
        });
    }
    // The KeyIvInit path accepts only a 16-byte key, i.e. Serpent-128.
    tally.check(
        "KeyIvInit rejects a 32-byte key",
        ctr::Ctr128BE::<serpent::Serpent>::new_from_slices(&key, &[0u8; 16]).is_err(),
        || "KeyIvInit accepted 32 bytes; recheck the M3 construction rule".into(),
    );
    tally.finish();
}

// ---------------------------------------------------------------------------
// draft-irtf-cfrg-xchacha-03

struct Draft {
    lines: Vec<String>,
}

impl Draft {
    fn load() -> Self {
        Self {
            lines: read_text(DRAFT).lines().map(str::to_string).collect(),
        }
    }
    /// Index of a section heading at column 0 (the table of contents is indented).
    fn section(&self, heading: &str) -> usize {
        self.lines
            .iter()
            .position(|l| l.starts_with(heading))
            .unwrap_or_else(|| panic!("section {heading}"))
    }
    /// Hex value after `label:` inside the section starting at `start`.
    fn value(&self, start: usize, label: &str) -> Vec<u8> {
        let refs: Vec<&str> = self.lines.iter().map(String::as_str).collect();
        let at = (start + 1..refs.len())
            .find(|&i| refs[i].trim() == format!("{label}:"))
            .unwrap_or_else(|| panic!("label {label}"));
        let (v, _) = hex_until(&refs, at + 1, |l| {
            let t = l.trim();
            t.ends_with(':') || t.starts_with("Counter:") || (!l.starts_with(' ') && !t.is_empty())
        });
        v
    }
    fn counter(&self, start: usize) -> u64 {
        self.lines[start..]
            .iter()
            .find_map(|l| {
                l.trim()
                    .strip_prefix("Counter: ")
                    .map(|v| v.parse().expect("counter"))
            })
            .expect("Counter")
    }
}

const DRAFT: &str = "ietf/draft-irtf-cfrg-xchacha-03.txt";

#[test]
fn hchacha20_draft() {
    let d = Draft::load();
    let start = d.section("2.2.1.  Test Vector for the HChaCha20 Block Function");
    let mut tally = Tally::new(
        "HChaCha20 (XChaCha20 subkey)",
        CHACHA,
        "draft §2.2.1",
        DRAFT,
    );
    let body = d.lines[start..start + 60].join("\n");
    let key_txt = body
        .split("Key = ")
        .nth(1)
        .expect("Key")
        .split('.')
        .next()
        .expect("key");
    let key = hex(&key_txt.replace(char::is_whitespace, ""));
    let nonce_txt = body
        .split("Nonce = (")
        .nth(1)
        .expect("Nonce")
        .split(')')
        .next()
        .expect("nonce");
    let nonce = hex(nonce_txt);
    let out_txt = body
        .split("resulting in the following 256-bit key:")
        .nth(1)
        .expect("subkey")
        .split("Resultant HChaCha20 subkey")
        .next()
        .expect("subkey");
    let expected = hex(out_txt);
    assert_eq!((key.len(), nonce.len(), expected.len()), (32, 16, 32));
    let k = chacha20::Key::try_from(&key[..]).expect("key");
    let input = chacha20::cipher::Array::try_from(&nonce[..]).expect("nonce");
    let got = chacha20::hchacha::<chacha20::R20>(&k, &input);
    tally.eq("§2.2.1", &expected, &got);
    tally.finish();
}

#[test]
fn xchacha20_draft() {
    use chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
    let d = Draft::load();
    let mut tally = Tally::new(
        "XChaCha20",
        CHACHA,
        "draft A.3.2 keystream and ciphertext",
        DRAFT,
    );
    for heading in ["A.3.2.1.  Block Counter = 0", "A.3.2.2.  Block Counter = 1"] {
        let st = d.section(heading);
        let (key, iv, pt) = (
            d.value(st, "Key"),
            d.value(st, "IV"),
            d.value(st, "Plaintext"),
        );
        let (ks_expected, ct_expected) = (d.value(st, "Keystream"), d.value(st, "Ciphertext"));
        let counter = d.counter(st);
        let mut c = chacha20::XChaCha20::new_from_slices(&key, &iv).expect("key/iv");
        c.seek(64 * counter);
        let mut ks = vec![0u8; ks_expected.len()];
        c.apply_keystream(&mut ks);
        tally.eq(format!("{heading} keystream"), &ks_expected, &ks);
        let mut c = chacha20::XChaCha20::new_from_slices(&key, &iv).expect("key/iv");
        c.seek(64 * counter);
        let mut ct = pt.clone();
        c.apply_keystream(&mut ct);
        tally.eq(format!("{heading} ciphertext"), &ct_expected, &ct);
    }
    tally.finish();
}

#[test]
fn xchacha20_poly1305_draft() {
    use chacha20poly1305::XChaCha20Poly1305;
    use chacha20poly1305::aead::{Aead, KeyInit, Nonce, Payload};
    let d = Draft::load();
    let st = d.section("A.3.1.  AEAD_XCHACHA20_POLY1305");
    let mut tally = Tally::new(
        "XChaCha20-Poly1305",
        CHACHA,
        "draft A.3.1 seal/open/tamper",
        DRAFT,
    );
    let (pt, aad, key, iv) = (
        d.value(st, "Plaintext"),
        d.value(st, "AAD"),
        d.value(st, "Key"),
        d.value(st, "IV"),
    );
    let mut expected = d.value(st, "Ciphertext");
    expected.extend(d.value(st, "Tag"));
    let cipher = XChaCha20Poly1305::new_from_slice(&key).expect("key");
    let nonce = Nonce::<XChaCha20Poly1305>::try_from(&iv[..]).expect("nonce");
    let sealed = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: &pt,
                aad: &aad,
            },
        )
        .expect("seal");
    tally.eq("A.3.1 seal", &expected, &sealed);
    let opened = cipher.decrypt(
        &nonce,
        Payload {
            msg: &expected,
            aad: &aad,
        },
    );
    tally.check("A.3.1 open", opened.as_deref() == Ok(&pt[..]), || {
        "open failed".into()
    });
    let mut bad = expected.clone();
    *bad.last_mut().expect("tag") ^= 1;
    tally.check(
        "A.3.1 tag bit flip rejected",
        cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &bad,
                    aad: &aad,
                },
            )
            .is_err(),
        || "tampered tag accepted".into(),
    );
    tally.finish();
}

// ---------------------------------------------------------------------------
// Argon2 (RFC 9106 §5.1–5.3)

#[test]
fn argon2_rfc9106() {
    use argon2::{Algorithm, Argon2, AssociatedData, ParamsBuilder, Version};
    let file = "ietf/rfc9106.txt";
    let text = read_text(file);
    let lines: Vec<&str> = text.lines().collect();
    for (heading, alg, name) in [
        ("5.1.  Argon2d Test Vectors", Algorithm::Argon2d, "Argon2d"),
        ("5.2.  Argon2i Test Vectors", Algorithm::Argon2i, "Argon2i"),
        (
            "5.3.  Argon2id Test Vectors",
            Algorithm::Argon2id,
            "Argon2id",
        ),
    ] {
        let mut tally = Tally::new(name, ARGON2, &format!("RFC 9106 §{}", &heading[..3]), file);
        let st = lines
            .iter()
            .position(|l| *l == heading)
            .unwrap_or_else(|| panic!("{heading}"));
        let end = lines[st + 1..]
            .iter()
            .position(|l| !l.starts_with(' ') && !l.trim().is_empty() && !is_page_furniture(l))
            .map_or(lines.len(), |p| p + st + 1);
        let sec = &lines[st..end];
        let field = |label: &str| -> Vec<u8> {
            let i = sec
                .iter()
                .position(|l| l.trim_start().starts_with(label))
                .unwrap_or_else(|| panic!("{label}"));
            let first = sec[i].split_once(':').expect(":").1;
            let mut h = first.to_string();
            for l in &sec[i + 1..] {
                let t = l.trim();
                if t.is_empty() || is_page_furniture(l) {
                    continue;
                }
                if !t
                    .split_whitespace()
                    .all(|w| w.len() == 2 && w.chars().all(|c| c.is_ascii_hexdigit()))
                {
                    break;
                }
                h.push(' ');
                h.push_str(t);
            }
            hex(&h)
        };
        let num = |label: &str| -> u32 {
            let l = sec
                .iter()
                .find(|l| l.contains(label))
                .unwrap_or_else(|| panic!("{label}"));
            let after = l.split(label).nth(1).expect("value");
            after
                .trim()
                .split(|c: char| !c.is_ascii_digit())
                .next()
                .expect("digits")
                .parse()
                .expect("number")
        };
        let (m, t, p, tag_len) = (
            num("Memory:"),
            num("Passes:"),
            num("Parallelism:"),
            num("Tag length:") as usize,
        );
        let (pwd, salt, secret, ad, tag) = (
            field("Password[32]:"),
            field("Salt[16]:"),
            field("Secret[8]:"),
            field("Associated data[12]:"),
            field("Tag:"),
        );
        assert_eq!(
            (pwd.len(), salt.len(), secret.len(), ad.len(), tag.len()),
            (32, 16, 8, 12, tag_len)
        );
        let params = ParamsBuilder::new()
            .m_cost(m)
            .t_cost(t)
            .p_cost(p)
            .data(AssociatedData::new(&ad).expect("ad"))
            .output_len(tag_len)
            .build()
            .expect("params");
        let a = Argon2::new_with_secret(&secret, alg, Version::V0x13, params).expect("secret");
        let mut out = vec![0u8; tag_len];
        a.hash_password_into(&pwd, &salt, &mut out).expect("hash");
        tally.eq(format!("m={m} KiB t={t} p={p}"), &tag, &out);
        tally.finish();
    }
}

// ---------------------------------------------------------------------------
// KMAC (tiny-keccak)

fn kmac(
    strength: u32,
    key: &[u8],
    custom: &[u8],
    data: &[u8],
    out_len: usize,
    xof: bool,
) -> Vec<u8> {
    use tiny_keccak::{Hasher, IntoXof, Kmac, Xof};
    let mut k = if strength == 256 {
        Kmac::v256(key, custom)
    } else {
        Kmac::v128(key, custom)
    };
    k.update(data);
    let mut out = vec![0u8; out_len];
    if xof {
        k.into_xof().squeeze(&mut out);
    } else {
        k.finalize(&mut out);
    }
    out
}

#[test]
fn kmac_sp800_185_samples() {
    let file = "nist/sp800-185-kmac-samples.txt";
    let mut k128 = Tally::new("KMAC128", KECCAK, "SP 800-185 samples", file);
    let mut k256 = Tally::new("KMAC256", KECCAK, "SP 800-185 samples", file);
    let text = read_text(file);
    for block in text.split("\nSample = ").skip(1) {
        let get = |k: &str| -> String {
            block
                .lines()
                .find_map(|l| l.strip_prefix(&format!("{k} = ")).map(str::to_string))
                .unwrap_or_default()
        };
        let num = block
            .lines()
            .next()
            .expect("sample number")
            .trim()
            .to_string();
        let strength: u32 = get("Strength").parse().expect("strength");
        let l: usize = get("L").parse().expect("L");
        let out = kmac(
            strength,
            &hex(&get("Key")),
            get("S").as_bytes(),
            &hex(&get("Data")),
            l / 8,
            false,
        );
        let tally = if strength == 256 {
            &mut k256
        } else {
            &mut k128
        };
        tally.eq(format!("Sample #{num}"), &hex(&get("Outval")), &out);
    }
    k128.finish();
    k256.finish();
}

#[test]
fn kmac256_acvp() {
    let file = "acvp/KMAC-256-1.0/internalProjection.json";
    let d = json(file);
    let mut tally = Tally::new("KMAC256", KECCAK, "AFT/MVT (ACVP)", file);
    for g in groups(&d) {
        let xof = g["xof"].as_bool().expect("xof");
        let hex_custom = g["hexCustomization"].as_bool().expect("hexCustomization");
        for t in tests(g) {
            let (kb, mb, macb) = (n(t, "keyLen"), n(t, "msgLen"), n(t, "macLen"));
            if kb % 8 != 0 || mb % 8 != 0 || macb % 8 != 0 {
                tally.unreachable(
                    "bit-length key, message or MAC; tiny-keccak KMAC takes whole bytes",
                );
                continue;
            }
            let custom = if hex_custom {
                hx(t, "customizationHex")
            } else {
                s(t, "customization").as_bytes().to_vec()
            };
            let out = kmac(
                256,
                &hx(t, "key")[..kb as usize / 8],
                &custom,
                &hx(t, "msg")[..mb as usize / 8],
                macb as usize / 8,
                xof,
            );
            let expected = hx(t, "mac");
            match t["testPassed"].as_bool() {
                Some(want) => tally.check(n(t, "tcId"), (out == expected) == want, || {
                    format!("MVT testPassed={want}")
                }),
                None => tally.eq(n(t, "tcId"), &expected, &out),
            }
        }
    }
    tally.finish();
}

// ---------------------------------------------------------------------------
// RustCrypto ml-kem (ACVP FIPS 203), the third R24 cross-check partner

#[test]
#[allow(deprecated)]
fn ml_kem_1024_rustcrypto_acvp() {
    use ml_kem::array::Array;
    use ml_kem::{
        Decapsulate, DecapsulationKey, EncapsulationKey, ExpandedKeyEncoding, KeyExport, MlKem1024,
    };
    type Dk = DecapsulationKey<MlKem1024>;
    type Ek = EncapsulationKey<MlKem1024>;

    let file = "acvp/ML-KEM-keyGen-FIPS203/internalProjection.json";
    let mut keygen = Tally::new("ML-KEM-1024", MLKEM, "keyGen (seed d, z)", file);
    for g in groups(&json(file))
        .iter()
        .filter(|g| s(g, "parameterSet") == "ML-KEM-1024")
    {
        for t in tests(g) {
            let mut seed = hx(t, "d");
            seed.extend(hx(t, "z"));
            let dk = Dk::from_seed(Array::try_from(&seed[..]).expect("seed"));
            let ok = dk.encapsulation_key().to_bytes().as_slice() == &hx(t, "ek")[..]
                && dk.to_expanded_bytes().as_slice() == &hx(t, "dk")[..];
            keygen.check(n(t, "tcId"), ok, || "ek/dk mismatch".into());
        }
    }
    keygen.finish();

    let file = "acvp/ML-KEM-encapDecap-FIPS203/internalProjection.json";
    let mut encaps = Tally::new(
        "ML-KEM-1024",
        MLKEM,
        "encapsulation (deterministic m)",
        file,
    );
    let mut decaps = Tally::new("ML-KEM-1024", MLKEM, "decapsulation (AFT + VAL)", file);
    let mut checks = Tally::new(
        "ML-KEM-1024",
        MLKEM,
        "encapsulationKeyCheck / decapsulationKeyCheck",
        file,
    );
    for g in groups(&json(file))
        .iter()
        .filter(|g| s(g, "parameterSet") == "ML-KEM-1024")
    {
        for t in tests(g) {
            let id = n(t, "tcId");
            let ek_parse = || Ek::new(&Array::try_from(&hx(t, "ek")[..]).expect("ek length"));
            let dk_parse =
                || Dk::from_expanded_bytes(&Array::try_from(&hx(t, "dk")[..]).expect("dk length"));
            match s(g, "function") {
                "encapsulation" => {
                    let ek = ek_parse().expect("ek");
                    let (c, k) =
                        ek.encapsulate_deterministic(&Array::try_from(&hx(t, "m")[..]).expect("m"));
                    let ok = c.as_slice() == &hx(t, "c")[..] && k.as_slice() == &hx(t, "k")[..];
                    encaps.check(id, ok, || "c/k mismatch".into());
                    let k2 = dk_parse()
                        .expect("dk")
                        .decapsulate(&Array::try_from(&hx(t, "c")[..]).expect("c"));
                    decaps.eq(id, &hx(t, "k"), k2.as_slice());
                }
                "decapsulation" => {
                    // testPassed=false marks a modified ciphertext; k is the implicit-rejection key.
                    let k = dk_parse()
                        .expect("dk")
                        .decapsulate(&Array::try_from(&hx(t, "c")[..]).expect("c"));
                    decaps.eq(
                        format!("{id} ({})", s(t, "reason")),
                        &hx(t, "k"),
                        k.as_slice(),
                    );
                }
                "encapsulationKeyCheck" => {
                    let want = t["testPassed"].as_bool().expect("testPassed");
                    let got = ek_parse().is_ok();
                    checks.check(format!("ek {id}"), got == want, || {
                        format!("expected accept={want} got {got}")
                    });
                }
                "decapsulationKeyCheck" => {
                    let want = t["testPassed"].as_bool().expect("testPassed");
                    let got = dk_parse().is_ok();
                    checks.check(format!("dk {id}"), got == want, || {
                        format!("expected accept={want} got {got}")
                    });
                }
                other => panic!("function {other}"),
            }
        }
    }
    encaps.finish();
    decaps.finish();
    checks.finish();
}
