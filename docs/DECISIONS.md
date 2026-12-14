# pqmax decision record (M1)

M1 sets the libraries, their versions and their FIPS status, and records the known-answer gate. Evidence lives in `evidence/m1/`; vector provenance is in `tests/vectors/MANIFEST.md`; fetched sources are in the workspace's `research-inbox/cryptography/`. Director decisions cited by date are from the M1 thread, 2026-12-14.

FIPS wording used throughout (Director): **"AWS-LC FIPS-branch 4.3.0 in FIPS mode; not a CMVP-validated configuration on this PC."** pqmax never claims "FIPS validated".

## Algorithms

| SPEC §3 algorithm | Profile | Library (crate version) | Underlying C library / module | FIPS status | Vectors and method |
|---|---|---|---|---|---|
| ML-KEM-1024 | both | aws-lc-rs 1.20.0, `fips` | AWS-LC FIPS-branch 4.3.0 (FIPS module version 4) | In the module; ML-KEM is an approved service on CMVP #5298/#5314 (module 3.1.0); not a validated configuration here (OI-2) | ACVP FIPS 203 encapDecap: decapsulation, VAL, key checks (on use) |
| ML-KEM-1024 (tests only, R24) | — | oqs 0.11.0 @ liboqs-rust 7f4f8a7 | liboqs 0.16.0+11 @ 2966c35 (mlkem-native, C path) | Not FIPS | ACVP keyGen (keypair_derand), decapsulation, VAL |
| ML-KEM-1024 (tests only, R24) | — | ml-kem 0.3.8 (RustCrypto) | pure Rust | Not FIPS | ACVP keyGen, deterministic encaps, decaps, key checks |
| ECDH P-384 / P-521 | Standard / Max | aws-lc-rs 1.20.0 | AWS-LC FIPS-branch 4.3.0 | In the module; KAS-ECC-SSC listed on #5298/#5314; not validated here | NIST CAVP KAS ECC CDH primitive; CAVP PKV and ACVP keyVer through `agreement::agree` |
| HKDF-SHA-384 / SHA-512 | Standard / Max | aws-lc-rs 1.20.0 | AWS-LC FIPS-branch 4.3.0 | In the module (KDA-HKDF on the certificates); not validated here | ACVP KDA-HKDF SP 800-56C r2 (single and multi expansion); RFC 5869 App. A |
| AES-256-GCM | both | aws-lc-rs 1.20.0 | AWS-LC FIPS-branch 4.3.0 | In the module (AES-GCM on the certificates); not validated here | NIST CAVP gcmEncryptExtIV256 / gcmDecrypt256 (96-bit IV, 128-bit tag) |
| HMAC-SHA-384 / SHA-512 | Standard / Max | aws-lc-rs 1.20.0 | AWS-LC FIPS-branch 4.3.0 | In the module; not validated here | ACVP HMAC 2.0 |
| ECDSA P-384/SHA-384, P-521/SHA-512 | Standard / Max | aws-lc-rs 1.20.0 | AWS-LC FIPS-branch 4.3.0 | In the module; not validated here | CAVP 186-4 SigVer; ACVP FIPS 186-5 sigVer (P-521) |
| ML-DSA-87 | both | aws-lc-rs 1.20.0, stable `signature::ML_DSA_87_SIGNING` | AWS-LC FIPS-branch 4.3.0 | In the module; **ML-DSA is not listed as approved on #5298/#5314**; not validated here | ACVP keyGen (seed); sigVer / sigGen-signature verification with empty context |
| SLH-DSA-SHAKE-256s | Max | oqs 0.11.0 @ 7f4f8a7, `SlhDsaPureShake256s` | liboqs 2966c35 + slhdsa-c PR #52 (OI-6); identifier `SLH_DSA_PURE_SHAKE_256S`, version string `FIPS205` | Not FIPS | ACVP FIPS 205 sigVer, sigGen signatures, keyGen root consistency |
| FrodoKEM-1344-SHAKE (salted) | Max | oqs 0.11.0 @ 7f4f8a7 | liboqs 2966c35; upstream PQCrypto-LWEKE a2f9dec8 | Not FIPS | Team .rsp, decapsulation, version-matched |
| Classic McEliece-8192128 (non-f) | Max | oqs 0.11.0 @ 7f4f8a7 | liboqs 2966c35; SUPERCOP-20221025 (PQClean "clean") | Not FIPS | Team KAT package 20221023 .rsp, decapsulation, version-matched |
| HQC-256 (liboqs `HQC-5`) | Max | oqs 0.11.0 @ 7f4f8a7 | liboqs 2966c35; pqc-hqc/hqc 161cd4f, spec 2025-08-22 | Not FIPS | Team .rsp, decapsulation, version-matched |
| KMAC256 | Max | tiny-keccak 2.0.2 (`kmac`) | pure Rust | Not FIPS (KMAC is in the module but aws-lc-rs exposes no KMAC API) | SP 800-185 samples; ACVP KMAC (byte-aligned case only) |
| XChaCha20 | Max | chacha20 0.10.2 (`xchacha`) | pure Rust | Not FIPS | draft-irtf-cfrg-xchacha-03 A.3.2, §2.2.1 |
| XChaCha20-Poly1305 | Max | chacha20poly1305 0.11.0 | pure Rust | Not FIPS | draft-irtf-cfrg-xchacha-03 A.3.1 |
| Serpent-256 (CTR) | Max | serpent 0.6.0 + ctr 0.10.1 (`Ctr128BE`) | pure Rust | Not FIPS | NESSIE Serpent-256-128 (1284 vectors); CTR construction check |
| SHA-384 / SHA-512 / SHA3-512 | both | aws-lc-rs 1.20.0 (`digest`) | AWS-LC FIPS-branch 4.3.0 | In the module; not validated here | ACVP SHA2 1.0, SHA3 2.0 (AFT, MCT, LDT) |
| PBKDF2-HMAC-SHA-384 / SHA-512 | Standard / Max | aws-lc-rs 1.20.0 | AWS-LC FIPS-branch 4.3.0 | In the module (PBKDF on the certificates); not validated here | **Official vectors missing.** RFC 7914 SHA-256 vectors; cross-check vs RustCrypto pbkdf2 0.13.0 |
| Argon2id | Max | argon2 0.6.0 | pure Rust | Not FIPS (not an SP 800-132 KDF; PBKDF2 stays the final approved step, SPEC §6.3) | RFC 9106 §5.3 (and §5.1, §5.2) |
| Random numbers | both / Max | aws-lc-rs `rand`; OS `BCryptGenRandom` (M3) | AWS-LC FIPS-branch 4.3.0 DRBG | In the module; not validated here | No KAT (DRBG not reachable; not in SPEC §9.1) |

Exact versions are locked in `Cargo.lock` (crates.io), except `oqs`/`oqs-sys`, which Cargo records as a path because of the OI-6 `[patch]`. Their revision pin is enforced by `scripts/vendor-liboqs-rust.sh`, which checks liboqs-rust `7f4f8a7217b8c038a4236e106cfbe5268fd82816`, liboqs `2966c35b3b7691eda295d465b500673377250810` and the patch SHA-256.

## Choices

**Classic McEliece variant: non-f (`mceliece8192128`).** The f variant only speeds up key generation (semi-systematic form), which pqmax runs once per key pair. It has the same public-key, ciphertext and secret sizes. The non-f key generation is the plain specification algorithm, and only one variant needs to be supported and tested. liboqs on MSVC builds the "clean" implementation of both (no AVX2 path), so there is no performance reason to prefer f.

**HQC.** liboqs `HQC-5` is HQC-256 (NIST level 5) from the official repository pqc-hqc/hqc @ 161cd4f, specification version 2025-08-22 (liboqs `docs/algorithms/kem/hqc.yml`: `spec-version: 2025-08-22`). HQC is "selected" by NIST (March 2025), not standardised.

**SLH-DSA identifier.** The bundled liboqs has no SPHINCS+ (removed in 0.16.0). The enabled algorithm is `OQS_SIG_alg_slh_dsa_pure_shake_256s` = `"SLH_DSA_PURE_SHAKE_256S"`, version string `FIPS205`, pk 64 / sk 128 / sig 29,792 bytes (FIPS 205 Table 2). It passes ACVP FIPS 205 vectors once OI-6 is applied.

**FrodoKEM naming.** liboqs 0.16.0 release note: "Existing FrodoKEM in 0.15.0 was renamed to ephemeral FrodoKEM (`KEM_efrodokem_<640|976|1344>_<aes|shake>`), and the salted variant of FrodoKEM was added under the prior names". The current FrodoKEM specification calls the salted variant FrodoKEM and the ephemeral one eFrodoKEM, so SPEC's FrodoKEM-1344-SHAKE is the salted variant (Director, 2026-12-14): ct 21,696 bytes. Vectors are `FrodoKEM/KAT/PQCkemKAT_43088_shake.rsp` at the same upstream commit.

**KMAC256 crate: tiny-keccak 2.0.2 (`kmac`).** SPEC §4 names it. aws-lc-rs exposes no KMAC. It passes the SP 800-185 samples and the one byte-aligned ACVP case. It takes whole bytes only, which is all pqmax needs.

**CTR mode: RustCrypto `ctr` 0.10.1, `Ctr128BE<Serpent>`.** CTR is a mode construction around the Serpent primitive, not a primitive. `ctr` is the RustCrypto crate built for the `cipher` traits that `serpent` implements. `Ctr128BE` with IV = 64-bit chunk index ‖ 64-bit zero yields counter blocks i ‖ j exactly as SPEC §6.5 requires. The construction check confirms keystream block j = Serpent_K(i ‖ j).
**M3 rule:** `serpent` 0.6.0 declares `KeySize = U16`, so `Ctr128BE::<Serpent>::new(key, iv)` would be **Serpent-128**. Build the cipher with `Serpent::new_from_slice(&32-byte key)` and wrap it with `CtrCore::inner_iv_slice_init` + `StreamCipherCoreWrapper::from_core`. A test asserts that the `KeyIvInit` path rejects a 32-byte key.

**ML-DSA-87 from aws-lc-rs.** It is reachable on the stable path (`signature::ML_DSA_87_SIGNING`, no `unstable`); `api_probe` shows it. pqmax-kat enables `unstable` (test crate only, Director 2026-12-14) to try the non-empty-context vectors. The bundled FIPS module 4 refuses non-empty contexts: all 42 such calls returned `Err`, recorded as not reachable. **M2 rule:** pqmax signs and verifies with an empty context.

**Test-only crates.** `serde_json` 1.0.157 parses ACVP JSON in pqmax-kat only (never in a decryption path). `ml-kem` 0.3.8, `pbkdf2` 0.13.0 and `sha2` 0.11.3 are dev-dependencies for cross-checks.

## liboqs algorithms disabled by default

The pinned liboqs (2966c35) enables FrodoKEM, Classic McEliece, HQC, ML-KEM and SLH-DSA by default. None was enabled over a default-off flag.

| Algorithm | Default in 2966c35 | History and quoted reason | Action |
|---|---|---|---|
| HQC | on | 0.13.0: "HQC: Disabled HQC by default until a new security flaw is fixed" (GHSA-3rxw-4v8q-9gq5, CVE-2025-48946, design flaw). 0.14.0: "CVE-2025-52473: Disabled compiler optimizations for HQC to avoid secret-dependent branches … HQC remains disabled by default." 0.16.0: "The HQC implementations in liboqs were updated to 20250822 spec … `KEM_hqc_<1|3|5>` is now enabled by default." | Enabled (default). See OI-5 |
| Classic McEliece | on (off from 0.17.0) | 0.17.0: "`OQS_ENABLE_KEM_CLASSIC_MCELIECE` now defaults to `OFF` … based on recent cryptanalysis reports, a BSI recommendation and the lack of upstream maintenance … liboqs version 0.18.0 is planned to remove Classic McEliece entirely." OQS TSC minutes 2026-10-20: "the new results are distinguishers … the community has not reached consensus"; "There is no urgency to remove the algorithm in the next release, because it is not considered broken"; BSI "recommended not using it in future products. It did not deprecate existing deployments"; "The upstream implementation OQS uses is no longer maintained." | Kept (SPEC §3; Director 2026-12-14). See OI-4 |

Sources: `research-inbox/cryptography/liboqs-release-notes/` (release JSON for 0.13.0–0.17.0 and the TSC minutes, with SHA-256s).

## CMVP certificates #5298 and #5314

Sources: `research-inbox/cryptography/cmvp-5298/`, `cmvp-5314/` (certificate pages and Security Policy PDFs, SHA-256 recorded).

| | #5298 | #5314 |
|---|---|---|
| Module | AWS-LC 3 Cryptographic Module (dynamic) | AWS-LC 3 Cryptographic Module (static) |
| Certified version | AWS-LC FIPS 3.1.0 | AWS-LC FIPS 3.1.0 |
| Built version (this repo) | AWS-LC 4.3.0, FIPS module version 4 (`fips-2025-09-12-lts`; aws-lc-fips-sys 0.14.5) | same |
| ML-KEM | Approved: "ML-KEM KeyGen", "ML-KEM EncapDecap", parameter sets ML-KEM-512/768/1024 (FIPS 203) | same |
| ML-DSA | Not listed | Not listed |
| Vendor-affirmed operational environments | "N/A for this module." | "N/A for this module." |

Tested operational environments, Security Policy Table 3, word for word (identical in both policies):

| Operating System | Hardware Platform | Processors | PAA/PAI | Hypervisor or Host OS | Version(s) |
|---|---|---|---|---|---|
| Amazon Linux 2023 | r8g.metal-24xl | Graviton4 (ARMv9) | Yes | N/A | AWS-LC FIPS 3.1.0 |
| Amazon Linux 2023 | c6i.metal | Intel Xeon Platinum 8375C (AES-NI) | Yes | N/A | AWS-LC FIPS 3.1.0 |
| Amazon Linux 2023 | r8g.metal-24xl | Graviton4 (ARMv9) | No | N/A | AWS-LC FIPS 3.1.0 |
| Amazon Linux 2023 | c6i.metal | Intel Xeon Platinum 8375C (AES-NI) | No | N/A | AWS-LC FIPS 3.1.0 |

**Match verdict for this PC (Windows 11, x86-64, MSVC): no match.** Neither the operating system nor the built module version (4.3.0 vs 3.1.0) matches either certificate. SPEC §4's "AWS-LC FIPS 3.0 module … (CMVP 5298/5314)" is inaccurate: the certificates are for 3.1.0. See OI-2.

## Rules inherited by M2/M3

- **SLH-DSA length gate (mandatory):** reject any SLH-DSA-SHAKE-256s signature that is not exactly 29,792 bytes before calling verify. The safe oqs API accepts shorter signatures, and liboqs #2587 ("Fixed out-of-bounds read in SLH-DSA verification on a short signature", liboqs 0.17.0 release note) is not in 2966c35.
- **ML-KEM key validation happens on use:** aws-lc-rs `EncapsulationKey::new` / `DecapsulationKey::new` check length only (documented in aws-lc-rs `kem.rs`). The FIPS 203 §7.2/§7.3 checks run in `encapsulate()` / `decapsulate()`, and the ACVP key-check vectors confirm this (10 + 10). Treat an encapsulation or decapsulation error as a key error; never trust `new()` alone.
- **ML-DSA:** use an empty context (see above).
- **Serpent-256-CTR:** build it as described under "CTR mode".
- **CNSA ordering (R12):** in every concatenated KDF input, the approved secret (ML-KEM) comes first.

## Open items

| ID | Item | Status |
|---|---|---|
| OI-1 | aws-lc-rs FIPS build fallback | Not needed: the `fips` build succeeds on Windows MSVC (`evidence/m1/build-awslc-fips.log`). It needs NASM, libclang, `PROCESSOR_ARCHITECTURE=AMD64` and a short target path (`reports/installs.md`). |
| OI-2 | FIPS claim | AWS-LC FIPS-branch 4.3.0 in FIPS mode; not a CMVP-validated configuration on this PC (OS and version mismatch with #5298/#5314; ML-DSA not an approved service there). For the owner brief. |
| OI-3 | liboqs source | liboqs-rust 7f4f8a7 is unreleased (git dependency). Correction: liboqs 2966c35 is **0.16.0 final + 11 commits** (`CMakeLists.txt` `OQS_VERSION_PRE_RELEASE ""`; GitHub compare 0.16.0…2966c35: ahead 11, behind 0), not 0.16.0-rc1. The crate's `+liboqs-0.16.0-rc1` version string is stale. #2587 is missing (see the length gate). |
| OI-4 | Classic McEliece future | liboqs 0.17.0 turns it off by default; 0.18.0 plans to remove it. Future liboqs releases may stop shipping it. For the owner brief. |
| OI-5 | HQC CVE-2025-52473 and CVE-2025-48946 | **CVE-2025-48946** (GHSA-3rxw-4v8q-9gq5, an HQC design flaw): liboqs 0.13.0 "Disabled HQC by default until a new security flaw is fixed" (PR #2122). 0.16.0 replaced HQC with the official 2025-08-22 implementation (PR #2407) and enabled it by default again, but no release note or advisory in the filed sources says CVE-2025-48946 is fixed. Status: not confirmed fixed. **CVE-2025-52473**: not confirmed fixed. The 0.14.0 mitigation ("Disabled compiler optimizations for HQC", commit 4215362) is not in 2966c35. 0.16.0 replaced the code with the official 2025-08-22 implementation, which compiles at normal optimisation. The CVE is scoped to "Clang 17-20 for optimizations above -O0" (GHSA-qq3m-rq9v-jfgm); our HQC build uses MSVC cl 19.52, outside that scope. No upstream statement confirms the new code is free of the issue. **Gate (owner, M2 plan):** before HQC-256 ships in Max (M3), confirm both CVEs are fixed in the pinned implementation; if either is not, stop and escalate to the Director as a blocker. HQC is not used by Standard, so M2 is not blocked. |
| OI-6 | Patched vendored liboqs | `patches/liboqs-slhdsa-pr52.diff` = slhdsa-c PR #52 "Fix endianness detection when `__BYTE_ORDER__` is undefined (MSVC)", merge commit c950277256135e43338f1da4764b442cefe47adc, merged 2026-10-24. Fixes liboqs issue #2516 (open). Diff SHA-256 `7d4221217d0f166bddfee6068cfb9d44653628c413c98ac79c5f68015cf86e5a` (byte-identical to `https://github.com/pq-code-package/slhdsa-c/pull/52.diff`). Patched file `src/sig/slh_dsa/slh_dsa_c/plat_local.h`: before SHA-256 `ecf0489257d61907bc61a5138d528339d22674b197455727ad993a43ffeceaf4` (git blob f1bf1e3 = the PR's pre-image), after SHA-256 `affe337c8e750a208081ba14d518e63a4ba5c595b5c73d781c0a1261c0eefa8a` (blob d911eec = the PR's post-image). Applied by `scripts/vendor-liboqs-rust.sh` to `E:/tools/liboqs-rust-pr52` (a short path; liboqs paths exceed MAX_PATH under the workspace) and used through `[patch]`. Build check `evidence/m1/slhdsa-msvc-branch-check.txt`: on MSVC, `__BYTE_ORDER__` and `SLH_SYS_LITTLE_ENDIAN` are both undefined. PR #52 alone does not define `SLH_SYS_LITTLE_ENDIAN` (liboqs 0.17.0 gets that from a later slhdsa-c change to `slh_sys.h`, outside PR #52), so MSVC compiles PR #52's portable branch: `rev8_be32` reads bytes in memory order and is correct on any endianness. Unpatched, `rev8_be32(x)` is the identity macro. No big-endian or identity branch remains in the patched file. Drop the patch when liboqs ≥ 0.17.0 is adopted. |
| OI-7 | Mixed C runtimes | liboqs forces `/MT` on MSVC (`.CMake/compiler_opts.cmake:229`) while Rust and AWS-LC use `/MD`; the linker warns LNK4098. The KATs are unaffected. M2 should check that no memory allocated by one runtime is freed by the other (the safe oqs API copies into Rust-owned buffers), or align the runtimes. |
| — | PBKDF2-HMAC-SHA-384/512 official vectors | Missing (no NIST/IETF set; Wycheproof not an allowed origin). Cross-check only. Acceptance §7 is short until the owner decides (Director will raise at M1 close). |
