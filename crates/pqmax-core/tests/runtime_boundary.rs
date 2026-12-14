//! OI-7: the C-runtime boundary between Rust and liboqs (owner constraint, M3).
//!
//! The shipped build links one C runtime: Rust with `+crt-static` (libcmt),
//! AWS-LC with `CMAKE_MSVC_RUNTIME_LIBRARY=MultiThreaded`, liboqs with its own
//! `/MT`. This test binary is built with the same flags and the same liboqs as
//! pqmax.exe (`.cargo/config.toml` from scripts/bootstrap.ps1; build.rs refuses
//! anything else), so it exercises the shipped configuration.
//!
//! Buffers cross the boundary both ways, for every liboqs algorithm pqmax uses
//! (FrodoKEM-1344-SHAKE, Classic McEliece-8192128, HQC-256, SLH-DSA-SHAKE-256s):
//! - Rust → liboqs: inputs allocated by Rust (`Vec`), copied into fresh
//!   Rust allocations of odd capacity, then read by liboqs;
//! - liboqs → Rust: outputs that liboqs writes into Rust-owned buffers, and
//!   liboqs-allocated objects (`OQS_KEM` / `OQS_SIG`, freed by liboqs on drop)
//!   created and freed many times, interleaved with Rust allocations.
//!
//! With two C runtimes, a free on the wrong heap corrupts it; this run would
//! then crash or give wrong secrets. The PE check below shows the structural
//! fact: neither this test binary nor pqmax.exe imports any C runtime DLL.
//! No unsafe code: everything goes through the safe `oqs` API.
#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::Command;

use oqs::{kem, sig};

const KEMS: [(kem::Algorithm, &str, usize); 3] = [
    (kem::Algorithm::FrodoKem1344Shake, "FrodoKEM-1344-SHAKE", 20),
    (
        kem::Algorithm::ClassicMcEliece8192128,
        "Classic McEliece-8192128",
        4,
    ),
    (kem::Algorithm::Hqc5, "HQC-256", 20),
];

/// Copies into a fresh Rust allocation whose capacity differs from its length,
/// so liboqs reads from a heap block it did not size.
fn rust_copy(b: &[u8], pad: usize) -> Vec<u8> {
    let mut v = Vec::with_capacity(b.len() + pad);
    v.extend_from_slice(b);
    v
}

#[test]
fn kem_buffers_cross_both_ways_under_the_shipped_build() {
    oqs::init();
    for (alg, name, rounds) in KEMS {
        let mut churn: Vec<Vec<u8>> = Vec::new();
        for r in 0..rounds {
            // liboqs-allocated object, freed by liboqs when dropped.
            let k = kem::Kem::new(alg).unwrap();
            // liboqs writes into Rust-allocated buffers.
            let (pk, sk) = k.keypair().unwrap();
            // Rust-allocated copies go back in.
            let pk2 = rust_copy(pk.as_ref(), 7 + r);
            let sk2 = rust_copy(sk.as_ref(), 13 + r);
            drop((pk, sk));
            churn.push(vec![r as u8; 4096 + 97 * r]);
            let k2 = kem::Kem::new(alg).unwrap();
            let (ct, ss) = k2
                .encapsulate(k2.public_key_from_bytes(&pk2).unwrap())
                .unwrap();
            let ct2 = rust_copy(ct.as_ref(), 3);
            drop(k2);
            let ss2 = k
                .decapsulate(
                    k.secret_key_from_bytes(&sk2).unwrap(),
                    k.ciphertext_from_bytes(&ct2).unwrap(),
                )
                .unwrap();
            assert_eq!(
                ss.as_ref(),
                ss2.as_ref(),
                "{name} round {r}: shared secrets differ"
            );
            // A changed ciphertext must give a different secret (implicit rejection), not a crash.
            let mut bad = ct2.clone();
            bad[0] ^= 1;
            let ss3 = k
                .decapsulate(
                    k.secret_key_from_bytes(&sk2).unwrap(),
                    k.ciphertext_from_bytes(&bad).unwrap(),
                )
                .unwrap();
            assert_ne!(
                ss.as_ref(),
                ss3.as_ref(),
                "{name} round {r}: implicit rejection"
            );
            if churn.len() > 8 {
                churn.remove(0);
            }
        }
        println!(
            "BOUNDARY | {name} | {rounds} rounds of keygen/encaps/decaps; Rust-allocated inputs, liboqs-written outputs, liboqs objects freed on drop | ok"
        );
    }
}

#[test]
fn slh_dsa_buffers_cross_both_ways_under_the_shipped_build() {
    oqs::init();
    let mut churn: Vec<Vec<u8>> = Vec::new();
    for r in 0..3usize {
        let s = sig::Sig::new(sig::Algorithm::SlhDsaPureShake256s).unwrap();
        let (pk, sk) = s.keypair().unwrap();
        let pk2 = rust_copy(pk.as_ref(), 5 + r);
        let sk2 = rust_copy(sk.as_ref(), 9 + r);
        drop((pk, sk));
        let msg = rust_copy(&vec![0x5A ^ r as u8; 1000 + r], 11);
        let sg = s
            .sign(&msg, s.secret_key_from_bytes(&sk2).unwrap())
            .unwrap();
        let sg2 = rust_copy(sg.as_ref(), 17);
        drop(sg);
        churn.push(vec![1; 65_536]);
        let s2 = sig::Sig::new(sig::Algorithm::SlhDsaPureShake256s).unwrap();
        assert!(
            s2.verify(
                &msg,
                s2.signature_from_bytes(&sg2).unwrap(),
                s2.public_key_from_bytes(&pk2).unwrap()
            )
            .is_ok(),
            "round {r}: verify"
        );
        let mut bad = sg2.clone();
        bad[100] ^= 1;
        assert!(
            s2.verify(
                &msg,
                s2.signature_from_bytes(&bad).unwrap(),
                s2.public_key_from_bytes(&pk2).unwrap()
            )
            .is_err(),
            "round {r}: changed signature accepted"
        );
    }
    println!(
        "BOUNDARY | SLH-DSA-SHAKE-256s | 3 rounds of keygen/sign/verify; Rust-allocated inputs, liboqs-written outputs, liboqs objects freed on drop | ok"
    );
}

/// The pqmax-core wrappers (the code pqmax.exe runs) over the same boundary.
#[test]
fn pqmax_core_wrappers_round_trip() {
    use pqmax_core::pqc::{self, ExtraKem};
    for k in ExtraKem::ALL {
        let (pk, sk) = k.keypair().unwrap();
        let (ct, ss) = k.encapsulate(&pk).unwrap();
        assert_eq!(*ss, *k.decapsulate(&sk, &ct).unwrap(), "{}", k.name());
        assert!(
            k.encapsulate(&pk[1..]).is_err(),
            "{}: short public key accepted",
            k.name()
        );
    }
    let (pk, sk) = pqc::slh_keypair().unwrap();
    assert_eq!(pqc::slh_public_from_secret(&sk), Some(&pk[..]));
    let sg = pqc::slh_sign(&sk, b"m").unwrap();
    assert!(pqc::slh_verify(&pk, b"m", &sg));
    assert!(
        !pqc::slh_verify(&pk, b"m", &sg[..sg.len() - 1]),
        "length gate"
    );
    println!(
        "BOUNDARY | pqmax-core pqc wrappers (3 KEMs + SLH-DSA) | round trip, short key refused, length gate | ok"
    );
}

// ---------------------------------------------------------------------------
// PE import check: which DLLs a binary loads at start-up.

fn u16le(b: &[u8], o: usize) -> usize {
    u16::from_le_bytes([b[o], b[o + 1]]) as usize
}
fn u32le(b: &[u8], o: usize) -> usize {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]) as usize
}

/// Names of the DLLs in the import and delay-import tables of a PE32+ file.
pub fn pe_imports(b: &[u8]) -> Vec<String> {
    let pe = u32le(b, 0x3C);
    assert_eq!(&b[pe..pe + 4], b"PE\0\0", "not a PE file");
    let coff = pe + 4;
    let nsec = u16le(b, coff + 2);
    let opt = coff + 20;
    let opt_size = u16le(b, coff + 16);
    assert_eq!(u16le(b, opt), 0x20B, "not PE32+");
    let dirs = opt + 112;
    let secs = opt + opt_size;
    let rva_to_off = |rva: usize| -> usize {
        for i in 0..nsec {
            let s = secs + 40 * i;
            let (vsize, va, raw_size, raw) = (
                u32le(b, s + 8),
                u32le(b, s + 12),
                u32le(b, s + 16),
                u32le(b, s + 20),
            );
            if rva >= va && rva < va + vsize.max(raw_size) {
                return rva - va + raw;
            }
        }
        panic!("RVA {rva:#x} is in no section");
    };
    let cstr = |off: usize| -> String {
        let end = b[off..].iter().position(|&c| c == 0).unwrap();
        String::from_utf8_lossy(&b[off..off + end]).into_owned()
    };
    let mut out = Vec::new();
    // Directory 1: imports (20-byte descriptors, name RVA at +12).
    // Directory 13: delay imports (32-byte descriptors, name RVA at +4).
    for (dir, size, name_at) in [(1usize, 20usize, 12usize), (13, 32, 4)] {
        let rva = u32le(b, dirs + 8 * dir);
        if rva == 0 {
            continue;
        }
        let mut d = rva_to_off(rva);
        loop {
            let name = u32le(b, d + name_at);
            if name == 0 {
                break;
            }
            out.push(cstr(rva_to_off(name)));
            d += size;
        }
    }
    out
}

fn is_crt_dll(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.starts_with("vcruntime")
        || n.starts_with("ucrtbase")
        || n.starts_with("api-ms-win-crt-")
        || n.starts_with("msvcr")
        || n.starts_with("msvcp")
}

fn check_binary(path: &Path) -> Vec<String> {
    let b = std::fs::read(path).unwrap_or_else(|e| panic!("reading {}: {e}", path.display()));
    let dlls = pe_imports(&b);
    let crt: Vec<&String> = dlls.iter().filter(|d| is_crt_dll(d)).collect();
    assert!(
        crt.is_empty(),
        "{} imports C runtime DLLs {crt:?}: the build mixes in a dynamic CRT (OI-7)",
        path.display()
    );
    dlls
}

#[test]
fn no_c_runtime_dll_is_imported() {
    let me = std::env::current_exe().unwrap();
    let dlls = check_binary(&me);
    println!("BOUNDARY | this test binary imports {dlls:?} | no C runtime DLL (static CRT) | ok");
    // <target>/tmp is CARGO_TARGET_TMPDIR; the binary is <target>/<profile>/pqmax.exe.
    let profile = if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    };
    let exe = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .parent()
        .unwrap()
        .join(profile)
        .join("pqmax.exe");
    assert!(
        exe.exists(),
        "{} not built; run the workspace build first (cargo test --workspace builds it)",
        exe.display()
    );
    let dlls = check_binary(&exe);
    assert!(
        dlls.iter()
            .any(|d| d.to_ascii_lowercase().starts_with("aws_lc_fips_")),
        "pqmax.exe should import the AWS-LC FIPS DLL: {dlls:?}"
    );
    assert!(
        !dlls.iter().any(|d| d.to_ascii_lowercase().contains("oqs")),
        "liboqs must be linked statically: {dlls:?}"
    );
    println!(
        "BOUNDARY | pqmax.exe imports {dlls:?} | no C runtime DLL, no liboqs DLL (static) | ok"
    );
    let fips = dlls
        .iter()
        .find(|d| d.to_ascii_lowercase().starts_with("aws_lc_fips_"))
        .unwrap();
    let fips_path = find_on_path(fips);
    let fdlls = check_binary(&fips_path);
    println!("BOUNDARY | {fips} imports {fdlls:?} | no C runtime DLL (MultiThreaded) | ok");
}

/// Cargo puts the aws-lc-fips-sys artifact folder on PATH for test runs.
fn find_on_path(name: &str) -> PathBuf {
    std::env::split_paths(&std::env::var_os("PATH").unwrap())
        .map(|d| d.join(name))
        .find(|p| p.is_file())
        .unwrap_or_else(|| panic!("{name} is not on PATH"))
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

fn fresh_dir(name: &str) -> PathBuf {
    let mut r = [0u8; 6];
    pqmax_core::random_fill(&mut r).unwrap();
    let d = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{}", pqmax_core::hex(&r)));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Starts `exe --version` with `decoys` first on PATH, the system folders after
/// it, and `cwd` as the current folder. Returns (exit code, stdout).
fn start(exe: &Path, decoys: &Path, cwd: &Path) -> (Option<i32>, String) {
    let root = std::env::var("SystemRoot").unwrap();
    let path = std::env::join_paths([
        decoys.to_path_buf(),
        Path::new(&root).join("System32"),
        PathBuf::from(&root),
    ])
    .unwrap();
    let o = Command::new(exe)
        .arg("--version")
        .env("PATH", path)
        .current_dir(cwd)
        .output()
        .unwrap();
    (
        o.status.code(),
        String::from_utf8_lossy(&o.stdout).trim().to_string(),
    )
}

/// Owner constraint (M3): pqmax.exe must not load a substitute AWS-LC or liboqs
/// DLL placed earlier on PATH.
///
/// liboqs is linked statically (no liboqs DLL exists; checked above), so the only
/// DLL to substitute is the AWS-LC FIPS module. The shipped layout is the
/// scripts/package.ps1 folder: pqmax.exe with that DLL beside it. Windows looks
/// in the application folder before the system folders, the current folder and
/// PATH, so a decoy elsewhere is never reached.
///
/// Two decoys of the same name, each of which stops the process at load time
/// if Windows picks it: a file that is not a PE image, and a real but different
/// DLL (System32 version.dll, renamed) that lacks AWS-LC's exports. Each decoy
/// is placed first on PATH and in the current folder. A control run (the same
/// exe with no DLL beside it) shows the decoys are effective: there the decoy is
/// found and the process does not start.
#[test]
fn decoy_aws_lc_dll_on_path_or_in_current_folder_is_not_loaded() {
    let exe = pqmax_exe();
    let real = find_on_path("aws_lc_fips_0_14_5_crypto.dll");
    let name = real.file_name().unwrap();
    let dist = fresh_dir("dll-dist");
    std::fs::copy(&exe, dist.join("pqmax.exe")).unwrap();
    std::fs::copy(&real, dist.join(name)).unwrap();
    let bare = fresh_dir("dll-bare");
    std::fs::copy(&exe, bare.join("pqmax.exe")).unwrap();

    let not_pe = fresh_dir("decoy-not-pe");
    std::fs::write(
        not_pe.join(name),
        b"pqmax decoy: not a PE image. If this is loaded the process cannot start.",
    )
    .unwrap();
    let other = fresh_dir("decoy-other-dll");
    let root = std::env::var("SystemRoot").unwrap();
    std::fs::copy(
        Path::new(&root).join("System32").join("version.dll"),
        other.join(name),
    )
    .unwrap();

    let (code, out) = start(&dist.join("pqmax.exe"), &dist, &dist);
    assert_eq!(code, Some(0), "packaged exe must start with its own DLL");
    println!("DLL-LOAD | packaged folder, no decoy | exit 0, \"{out}\" | ok");

    for (label, decoy) in [
        ("not-a-PE decoy", &not_pe),
        ("version.dll renamed decoy", &other),
    ] {
        // Control: without the real DLL beside the exe, Windows finds the decoy and fails.
        let (c, _) = start(&bare.join("pqmax.exe"), decoy, decoy);
        assert_ne!(
            c,
            Some(0),
            "{label}: control run started, so the decoy would not be detected"
        );
        println!(
            "DLL-LOAD | control: exe without its DLL, {label} first on PATH and in the current folder | process did not start (exit {c:?}) - the decoy is effective | ok"
        );
        // Packaged layout: the decoy first on PATH, and as the current folder.
        let (c, out) = start(&dist.join("pqmax.exe"), decoy, decoy);
        assert_eq!(
            c,
            Some(0),
            "{label}: packaged exe was affected by the decoy"
        );
        assert!(
            out.starts_with("pqmax "),
            "{label}: unexpected output {out:?}"
        );
        println!(
            "DLL-LOAD | packaged exe, {label} first on PATH and in the current folder | exit 0, \"{out}\": the DLL beside the exe was loaded, the decoy was not | ok"
        );
    }
}

/// pqmax.exe <-> AWS-LC FIPS DLL boundary (M3-close). pqmax.exe and the DLL each
/// link their own static C runtime, so each has its own heap. aws-lc-rs keeps
/// every DLL allocation in a `ManagedPointer` whose `Drop` calls the matching
/// AWS-LC `*_free` (`OPENSSL_free`, `EVP_PKEY_free`, `EVP_AEAD_CTX_free`, ...)
/// inside the DLL (aws-lc-rs 1.20.0 src/ptr.rs), and copies outputs into
/// Rust-owned buffers (src/cbb.rs). This test drives seal/open, KEM
/// encapsulate/decapsulate and sign/verify with Rust buffers of varied capacity,
/// interleaved with Rust allocations and with DLL objects created and dropped,
/// many times; a free on the wrong heap would corrupt one of them.
#[test]
fn fips_dll_buffers_are_allocated_and_freed_on_the_same_side() {
    use aws_lc_rs::signature::KeyPair;
    use aws_lc_rs::{aead, kem, rand, signature};
    let sr = rand::SystemRandom::new();
    let mut churn: Vec<Vec<u8>> = Vec::new();
    let rounds = 200usize;
    for r in 0..rounds {
        // AEAD: the DLL writes ciphertext and tag into a Rust Vec; Rust grows and frees it.
        let mut k = [0u8; 32];
        rand::fill(&mut k).unwrap();
        let key = aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_256_GCM, &k).unwrap());
        let len = 1 + (r * 977) % 70_000;
        let mut v = Vec::with_capacity(len + (r % 3) * 16);
        v.extend((0..len).map(|i| (i ^ r) as u8));
        let plain = v.clone();
        key.seal_in_place_append_tag(
            aead::Nonce::assume_unique_for_key([r as u8; 12]),
            aead::Aad::from(&[r as u8]),
            &mut v,
        )
        .unwrap();
        let opened = key
            .open_in_place(
                aead::Nonce::assume_unique_for_key([r as u8; 12]),
                aead::Aad::from(&[r as u8]),
                &mut v,
            )
            .unwrap();
        assert_eq!(opened, &plain[..], "round {r}: AES-256-GCM");
        drop(key); // EVP_AEAD_CTX freed by the DLL
        // KEM: EVP_PKEY objects live in the DLL; ciphertext and secret come back as Rust bytes.
        let dk = kem::DecapsulationKey::generate(&kem::ML_KEM_1024).unwrap();
        let ek_bytes = dk
            .encapsulation_key()
            .unwrap()
            .key_bytes()
            .unwrap()
            .as_ref()
            .to_vec();
        let ek = kem::EncapsulationKey::new(&kem::ML_KEM_1024, &ek_bytes).unwrap();
        let (ct, ss) = ek.encapsulate().unwrap();
        let ct_copy = ct.as_ref().to_vec();
        drop((ek, ct));
        let ss2 = dk.decapsulate(kem::Ciphertext::from(&ct_copy[..])).unwrap();
        assert_eq!(ss.as_ref(), ss2.as_ref(), "round {r}: ML-KEM-1024");
        churn.push(vec![r as u8; 4096 + 31 * r]);
        // Signatures: ML-DSA-87 into a Rust buffer; ECDSA P-521 returns an owned Signature.
        if r % 10 == 0 {
            let mut seed = [0u8; 32];
            rand::fill(&mut seed).unwrap();
            let ml =
                signature::PqdsaKeyPair::from_seed(&signature::ML_DSA_87_SIGNING, &seed).unwrap();
            let mut sig = vec![0u8; 4627];
            let n = ml.sign(&plain, &mut sig).unwrap();
            assert!(
                signature::UnparsedPublicKey::new(&signature::ML_DSA_87, ml.public_key().as_ref())
                    .verify(&plain, &sig[..n])
                    .is_ok()
            );
            let ec = signature::EcdsaKeyPair::generate(&signature::ECDSA_P521_SHA512_FIXED_SIGNING)
                .unwrap();
            let es = ec.sign(&sr, &plain).unwrap();
            let es_copy = es.as_ref().to_vec();
            drop((ec.public_key().as_ref().to_vec(), es));
            assert!(
                signature::UnparsedPublicKey::new(
                    &signature::ECDSA_P521_SHA512_FIXED,
                    ec.public_key().as_ref()
                )
                .verify(&plain, &es_copy)
                .is_ok()
            );
        }
        if churn.len() > 16 {
            churn.remove(0);
        }
    }
    println!(
        "BOUNDARY | pqmax <-> AWS-LC FIPS DLL | {rounds} rounds of AES-256-GCM seal/open (1..70,000 bytes, Rust buffers of varied capacity), ML-KEM-1024 keygen/encapsulate/decapsulate, and every 10th round ML-DSA-87 and ECDSA P-521 sign/verify; DLL objects freed by the DLL on drop, outputs owned by Rust | ok"
    );
}
