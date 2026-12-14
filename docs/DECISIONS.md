# pqmax decision record (M1, M2, M3)

M1 sets the libraries, their versions and their FIPS status, and records the known-answer gate. Evidence lives in `evidence/m1/`; vector provenance is in `tests/vectors/MANIFEST.md`; fetched sources are in the workspace's `research-inbox/cryptography/`. Director decisions cited by date are from the M1 thread, 2026-12-14.

Claim wording used throughout (owner, M2 plan): **"AWS-LC FIPS-branch 4.3.0 in FIPS mode; not a CMVP-validated configuration on this PC; ML-DSA-87 is not an approved service."** pqmax never writes "FIPS validated" or "CNSA 2.0 compliant" without that qualifier. The Max-only algorithms claim no FIPS credit.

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
| PBKDF2-HMAC-SHA-384 / SHA-512 | Standard / Max | aws-lc-rs 1.20.0 | AWS-LC FIPS-branch 4.3.0 | In the module (PBKDF on the certificates); not validated here | M1: official vectors missing; RFC 7914 SHA-256 vectors and a cross-check vs RustCrypto pbkdf2 0.13.0. **M2: Wycheproof PbkdfTest 58/58 (SHA-384) and 58/58 (SHA-512), 0 failures; the gap is closed** |
| Argon2id | Max | argon2 0.6.0 | pure Rust | Not FIPS (not an SP 800-132 KDF; PBKDF2 stays the final approved step, SPEC §6.3) | RFC 9106 §5.3 (and §5.1, §5.2) |
| Random numbers | both / Max | aws-lc-rs `rand`; Max adds the OS generator through `getrandom` 0.4.4 (`ProcessPrng`, the primitive behind BCryptGenRandom), mixed through SHA-512 (M3) | AWS-LC FIPS-branch 4.3.0 DRBG; Windows bcryptprimitives | DRBG in the module; not validated here. The mix claims no FIPS credit | No KAT (DRBG not reachable; not in SPEC §9.1). M3: two-source test `max_roundtrip.rs::rng_mixes_two_sources` |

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

## M2 decisions (Standard profile)

M2 evidence: `evidence/m2/`. Format: `FORMAT.md`.

**Shipped crates and dependencies.** `pqmax-core` (library) and `pqmax-cli` (binary `pqmax`), both `#![forbid(unsafe_code)]`. Normal dependencies, all named in SPEC §4:

- `aws-lc-rs` =1.20.0 with `fips` and `alloc` (no `unstable`);
- `zeroize` =1.9.2;
- `subtle` =2.6.1;
- `clap` =4.6.10 (std, derive, help, usage, error-context, wrap_help);
- `rpassword` =7.5.5.

There is no serde, no network crate and no `aws-lc-sys` in the shipped tree (`evidence/m2/summary.md`, cargo tree). liboqs is not linked into the M2 binary, so OI-7 does not apply to it.

**Certified-module check (OI-2), done once, 2026-12-13.** The certified module (AWS-LC FIPS 3.1.0, CMVP #5298/#5314) is not adopted, and AWS-LC FIPS-branch 4.3.0 is kept.

- aws-lc-fips-sys **0.13.11** is the crates.io release that bundles AWS-LC FIPS **3.1.0** (`AWSLC_VERSION_NUMBER_STRING "3.1.0"`; crate SHA-256 `df6ea8e07e2df15b9f09f2ac5ee2977369b06d116f0c4eb5fa4ad443b73c7f53`). Neighbouring releases: 0.13.10 bundles 3.0.0, 0.13.12 bundles 3.2.0, 0.13.17 bundles 3.6.0, and 0.14.5 (shipped) bundles 4.3.0.
- With aws-lc-rs 1.15.4 and `fips`, it **builds on this PC** in 72 s (measured, separate scratch target `E:/tools/certmod-target`). `try_fips_mode` reports FIPS mode on, and an ML-KEM-1024 keygen/encapsulate/decapsulate round trip succeeds.
- **ML-DSA-87 is not exposed.** The 3.1.0 module has no ML-DSA in its FIPS boundary (`include/openssl/nid.h` has no `NID_MLDSA87`). aws-lc-rs 1.15.4 compiles its ML-DSA module only under `#[cfg(all(feature = "unstable", not(feature = "fips")))]` (`src/lib.rs`).
- pqmax Standard needs ML-DSA-87 for signatures (SPEC §3), and the M1 ML-DSA-87 vectors cannot run against this build. The adoption rule ("every M1 vector passes again") therefore fails, and the M1 vectors were not re-run against it.
- The certified module would not remove the claim qualifier anyway: Windows is not a tested environment on either certificate.

**PBKDF2 ceiling 2^26 = 67,108,864 iterations.**

- The parser refuses a stored count outside [600,000, 2^26] before any derivation, with an error that names the stanza and the field (exit 5). The encoder refuses the same.
- Calibration measured 2,049,000 iterations for 1 s + 10 % on this PC, so the ceiling is about 33× that count.
- Worst single password-stanza tamper case: **22.45 s** (measured, M2 final run at `cd06bee`, `evidence/m2/test-results.txt`), at a flipped stored count of 34,154,432, with 4 threads busy. A stanza at the ceiling is estimated at about 36–39 s.
- **At most 4 password stanzas per file** (Director, 2026-12-14): refused by the parser before any derivation and by the encoder; worst case 4 × the ceiling, about 2.6 min (estimated). See FORMAT.md §3.3 and §10 choice 7. Test: `standard_tamper.rs::password_stanza_limit`.

**Signer key on decrypt (`--signer <pub>`).** Confirmed by the Director as an addition to SPEC §7 (M3 plan, 2026-12-14), unchanged for Max. It is needed because the signature block holds only the signer's fingerprint (SPEC §6.6). A signed file without `--signer` is refused (exit 8), and so is `--signer` on an unsigned file. Both signatures must verify.

**Safe output.**

- The temporary file `.pqmax-tmp-<16 hex>` is opened with `FILE_FLAG_DELETE_ON_CLOSE` (std `OpenOptionsExt`, no `unsafe`, no new crate).
- Commit sets the mtime, flushes, then calls `hard_link` (which never replaces a file), and closes the handle.
- Ctrl+C, a kill, or any error leaves nothing. This is tested with a real CTRL_C_EVENT and with TerminateProcess during a 1 GiB decrypt.
- Power loss can still leave the temporary file (FORMAT.md §8).
- The HIDDEN attribute is not used, because the final hard link would inherit it.

**FIPS module DLL.** On Windows, aws-lc-fips-sys 0.14.5 builds the module as `aws_lc_fips_0_14_5_crypto.dll`, and `pqmax.exe` needs it next to it or on PATH. `scripts/package.ps1` copies the exe and the exact DLL it links (found from Cargo's build-script output) into one folder, writes SHA-256 sums, and starts the packaged exe with a minimal PATH. It never overwrites.

**Clean-clone build.**

- `scripts/bootstrap.ps1 [-VendorPath <dir>]` vendors liboqs-rust 7f4f8a7 with liboqs 2966c35 and applies PR #52 (patch SHA-256 checked before and after).
- It checks the tools and sets CARGO_HOME, CARGO_TARGET_DIR, LIBCLANG_PATH, the NASM PATH, `PROCESSOR_ARCHITECTURE=AMD64` and the job caps.
- It writes `.cargo/config.toml`, including `[patch]` and `[env]`.
- It is idempotent, and it refuses rather than deletes or overwrites.
- `pqmax-core/build.rs` refuses a build where `PROCESSOR_ARCHITECTURE` is not AMD64.
- `pqmax-kat/build.rs` also refuses a missing `[patch]` (oqs resolved from git) and a `plat_local.h` that is not the PR #52 post-image (SHA-256). It uses `sha2` =0.11.3, already pinned, as a build-dependency.

**Wycheproof (allowed source, M2).**

- One pinned commit: C2SP/wycheproof `c0cfeee0654850a5f407628a00381e6e685227cd`.
- 22 files, each matching its git blob hash (`tests/vectors/MANIFEST.md`; `research-inbox/cryptography/wycheproof/source.md`).
- **PBKDF2-HMAC-SHA-384 and -SHA-512: 58/58 each, 0 failures. This closes the M1 gap with official vectors.**
- All reachable sets pass with 0 failures. Unreachable sets are listed with reasons (`evidence/m2/summary.md`).

**ML-DSA-87 two-way cross-check.** aws-lc-rs ↔ liboqs (oqs feature `ml_dsa`, test crate only), empty context:

- 100 key/message pairs each way, including empty, 1 MiB and 65,537-byte messages;
- 0 failures;
- a bit-flipped signature and a modified message were rejected in every pair.

This is a cross-check, not a KAT.

**Passphrase generation waits for a decision.** `eff-wordlist` 1.0.3 (crates.io) is AGPL-3.0 and depends on `rand` 0.8, so it is not adopted. Fetching the list from eff.org is outside MISSION §3's allowed download sources, so the Director has taken it to the owner (2026-12-14); it is not approved yet, and no copy of the list is used. Until the owner decides, `pqmax passphrase` reports "unsupported" (exit 4), and new passphrases must have at least 20 characters.

### Inherited rules: where each is tested

| Rule | Test (M2 unless stated) |
|---|---|
| ML-KEM key validation on use | `standard_roundtrip.rs::rule_malformed_mlkem_key_rejected`; Wycheproof MLKEMEncapsTest key check 269/269 and MLKEMDecapsValidationTest 9/9 |
| ML-DSA empty context | `standard_roundtrip.rs::rule_mldsa_empty_context_signatures`; ML-DSA-87 cross-check (liboqs `verify_with_ctx_str` with an empty context) |
| CNSA ordering (ML-KEM secret first) | `standard_roundtrip.rs::rule_cnsa_secret_first` |
| PBKDF2 floor and ceiling before derivation | `standard_roundtrip.rs::rule_pbkdf2_floor_and_ceiling`; `standard_tamper.rs::stored_iterations_below_floor_and_above_ceiling` |
| Unknown fields refused | `standard_roundtrip.rs::rule_unknown_metadata_and_trailing_refused` |
| SLH-DSA length gate | M1 construction check 4/4 (`evidence/m1/kat-summary.md`); M3: `runtime_boundary.rs::pqmax_core_wrappers_round_trip` (short signature refused before liboqs) |
| Serpent-256-CTR construction | M1 construction check 5/5; M3: `max_roundtrip.rs::serpent_key_size_guard` and every Max round trip |
| CNSA ordering (Max) | M3: `max.rs::kem_ikm` (ML-KEM first; FORMAT.md §14.3), exercised by every Max public-key round trip |

## M3 decisions (Max profile)

M3 evidence: `evidence/m3/`. Format: FORMAT.md §12–§16. **Max is not ready to ship: the HQC gate (OI-5) is open.**

**OI-7 resolved: one C runtime (static).**
- Every component now uses the static MSVC C runtime:
  - liboqs already forced `/MT`;
  - `scripts/bootstrap.ps1` writes `rustflags = ["-C", "target-feature=+crt-static"]` for `x86_64-pc-windows-msvc` into `.cargo/config.toml`;
  - with that flag, aws-lc-fips-sys builds AWS-LC with `CMAKE_MSVC_RUNTIME_LIBRARY=MultiThreaded`.
- Results (measured):
  - LNK4098 count 0;
  - pqmax.exe imports no C runtime DLL (no VCRUNTIME, no UCRT): `bcryptprimitives`, `kernel32`, `aws_lc_fips_0_14_5_crypto.dll`, `ntdll`, `api-ms-win-core-synch-l1-2-0`, `bcrypt`;
  - the FIPS DLL imports only `WS2_32` and `KERNEL32`. WS2_32 comes from AWS-LC's BIO socket code; pqmax never calls it and has no network code.
- The default target dir moved to `E:\tools\pqmax-target-mt`, so no `/MD` object can be reused.
- Both `pqmax-core/build.rs` and `pqmax-kat/build.rs` refuse to build without `crt-static`. `pqmax-core/build.rs` now also makes the PR #52 liboqs checks that `pqmax-kat/build.rs` already made, because pqmax-core links liboqs. It uses the same `sha2` =0.11.3 build-dependency.
- **Trade-off:** the plan preferred `/MD`. Getting `/MD` would mean editing liboqs's CMake (`compiler_opts.cmake`), which goes beyond the PR #52 patch scope and vendored-source rules. A CMake toolchain-file hook was rejected because aws-lc-fips-sys reads `CMAKE_TOOLCHAIN_FILE` too. A static CRT has one cost: CRT security fixes come with a rebuild, not with Windows Update.
- **Boundary test** (`crates/pqmax-core/tests/runtime_boundary.rs`, shipped build flags):
  - buffers cross the liboqs boundary both ways (Rust-allocated inputs; liboqs-written outputs; liboqs-allocated `OQS_KEM`/`OQS_SIG` objects freed by liboqs) for FrodoKEM-1344 (20 rounds), Classic McEliece-8192128 (4), HQC-256 (20) and SLH-DSA-SHAKE-256s (3);
  - the PE import check above covers the test binary, pqmax.exe and the FIPS DLL.
- No unsafe code.

**KAT gate rerun on the static-CRT build (A16).** `cargo test --release -j 4 -p pqmax-kat` at commit 7cb1020: 60 tests passed, 0 failed, 113 result rows, 0 failed cases (`evidence/m3/kat-gate-crt-static.txt`). The rows are 76 KAT-type rows (5,782 cases), 25 Wycheproof rows (3,248), 11 cross-check rows (1,810) and 1 construction row (5). Not-reachable cases are as recorded in M1 and M2 (reasons per row).

**DLL loading.** liboqs is static, so no liboqs DLL exists to substitute. The one DLL is the AWS-LC FIPS module. `runtime_boundary.rs::decoy_aws_lc_dll_on_path_or_in_current_folder_is_not_loaded` copies the exe and its DLL into one folder, as `scripts/package.ps1` does. It then starts the exe with a decoy `aws_lc_fips_0_14_5_crypto.dll` first on PATH and in the current folder. Two decoys are used: a non-PE file, and System32 `version.dll` renamed.
- The packaged exe started normally with each decoy (exit 0), so Windows loaded the DLL from the application folder.
- Control runs, with the exe alone: the decoy was found and the process did not start (0xC000012F for the non-PE file, 0xC0000139 for the renamed DLL). This shows the decoys are effective.
- **Limitation:** an exe run *without* its DLL beside it, such as `target/release/pqmax.exe` in a developer build, does search PATH. Only the packaged layout is protected. No loader hardening was added, because the available calls (`SetDefaultDllDirectories`, delay-load) need unsafe code or linker flags in the pqmax crates.

**Max-profile dependencies** (all named in SPEC §4, pinned as in pqmax-kat, whose KAT gate covers these builds):
- `oqs` (git 7f4f8a7, through the PR #52 `[patch]`; features `frodokem`, `classic_mceliece`, `hqc`, `slh_dsa`);
- `serpent` =0.6.0 and `ctr` =0.10.1;
- `chacha20` =0.10.2 (`xchacha`) and `chacha20poly1305` =0.11.0;
- `argon2` =0.6.0;
- `tiny-keccak` =2.0.2 (`kmac`);
- `getrandom` =0.4.4, already in Cargo.lock.

There is still no serde and no network crate.

**RNG construction.** Each 64-byte block is SHA-512("pqmax v1 rng" ‖ counter ‖ 64 bytes from AWS-LC ‖ 64 bytes from the OS), as in FORMAT.md §16.4. It is unpredictable if either source is. The OS source is `getrandom` (`ProcessPrng`), not a direct BCryptGenRandom call, which would need unsafe code; this departs from the SPEC's wording. The test `rng_mixes_two_sources` covers it.

**Argon2id ceilings.** m ≤ 4 GiB, t ≤ 16, p = 4 (FORMAT.md §10 choice 11). The parser checks them before any allocation, and the tamper suite times each refusal in ms.

**Max passphrases need a key file in this build (A14).** `pqmax` refuses a Max password recipient or Max keygen without `--keyfile` (exit 4, with operation, cause and remedy). This lasts until the generated-passphrase decision; the password-only Max round trip is recorded as blocked. Passphrases need at least 20 characters. `pqmax passphrase` still exits 4.

**YubiKey.** It sits behind the `ChallengeResponse` trait, and the only implementation is a test double, "untested on hardware". `--yubikey` is refused (exit 4).

**CLI worker thread.** liboqs Classic McEliece-8192128 key generation overflowed the 1 MiB Windows main-thread stack (STATUS_STACK_OVERFLOW, measured). `pqmax` now runs each command on a thread with a 64 MiB stack (`std::thread::Builder`; no unsafe code, no linker flag).

**Measured work (A15).** One Max password-stanza derivation at the floor (Argon2id 2 GiB, t=4, p=4 → PBKDF2 600,000 → key file → KDF) took 6.91 s, with a peak working set of 2,054 MiB (whole process, PID recorded in `evidence/m3`). The exhaustive password-stanza flip run is estimated at about 2.5 h, under the 12 h threshold, so it ran serialized at below-normal priority (`evidence/m3/summary.md`).

**Evidence run in parts.** One background run on this PC is limited to 2 h, and the full workspace run is estimated at about 4.5 h. The evidence therefore runs as parts from one commit, appended to `evidence/m3/test-results.txt`:
- A: the whole workspace except the long Max flip tests;
- S1–S2: the signature-block flips, in 2 halves;
- P01–P12: the exhaustive public-key flips in 12 byte ranges (a case costs about 0.3 s of CPU, mostly liboqs decapsulation in portable C);
- W1–W3: the exhaustive password-stanza flips in 3 byte ranges;
- Z: lint.

The union is the plan's `cargo test --release -j 4 --workspace -- --test-threads=1` test set. The test `exhaustive_parts_cover_every_bit` checks that the ranges cover every byte. Each part flips a freshly generated file of the identical layout. No test or check was weakened.

**Claim wording for Max.** The FIPS claim is the Standard one (above). The Max-only algorithms (FrodoKEM, Classic McEliece, HQC, SLH-DSA, XChaCha20, XChaCha20-Poly1305, Serpent, Argon2id, KMAC256 from tiny-keccak, the XOR combiner and the RNG mix) claim no FIPS credit. Max as a whole is "AWS-LC FIPS-branch 4.3.0 in FIPS mode for its approved components; not a CMVP-validated configuration on this PC; ML-DSA-87 is not an approved service".

## M3 corrections to earlier records

- **M1 KAT totals.** M1 reported 72 KAT rows / 5,124 cases. That included the pqmax SLH-DSA 29,792-byte length-gate row (4 cases), a construction check rather than a KAT. After the reclassification (commit ca1ec4a): 71 KAT rows / 5,120 cases plus 1 construction row / 4 cases, the same 72 / 5,124 in total. M2 reproduced 71 / 5,120 exactly.
- **Evidence encoding.** In `evidence/m2/test-results.txt`, `§` appears as `┬º`: PowerShell decoded cargo's UTF-8 output as the console code page. The M2 files are kept as recorded. `scripts/m2-evidence.ps1` now sets UTF-8 output, and the M3 evidence uses the fixed script.
- **Labels.** The PBKDF2 cross-check row now says its inputs are random and boundary values (the RFC 7914 file only anchors the result line), and the ACVP ECDSA reasons now name the correct curve/hash pairing for P-521.

## Open items

| ID | Item | Status |
|---|---|---|
| OI-1 | aws-lc-rs FIPS build fallback | Not needed: the `fips` build succeeds on Windows MSVC (`evidence/m1/build-awslc-fips.log`). It needs NASM, libclang, `PROCESSOR_ARCHITECTURE=AMD64` and a short target path (`reports/installs.md`). |
| OI-2 | FIPS claim | AWS-LC FIPS-branch 4.3.0 in FIPS mode; not a CMVP-validated configuration on this PC; ML-DSA-87 is not an approved service. (OS and version mismatch with #5298/#5314.) **M2 certified-module check:** AWS-LC FIPS 3.1.0 (aws-lc-fips-sys 0.13.11) builds on this PC with ML-KEM-1024, but it does not expose ML-DSA-87, so it is not adopted and 4.3.0 is kept (see M2 decisions). For the owner brief. |
| OI-3 | liboqs source | liboqs-rust 7f4f8a7 is unreleased (git dependency). Correction: liboqs 2966c35 is **0.16.0 final + 11 commits** (`CMakeLists.txt` `OQS_VERSION_PRE_RELEASE ""`; GitHub compare 0.16.0…2966c35: ahead 11, behind 0), not 0.16.0-rc1. The crate's `+liboqs-0.16.0-rc1` version string is stale. #2587 is missing (see the length gate). |
| OI-4 | Classic McEliece future | liboqs 0.17.0 turns it off by default; 0.18.0 plans to remove it. Future liboqs releases may stop shipping it. **M3 (owner):** kept in Max on the pinned liboqs (2966c35), where it is on by default; the planned upstream removal is recorded in `reports/M3-report.md`. It is never dropped without the owner's word. |
| OI-5 | HQC CVE-2025-52473 and CVE-2025-48946 | **CVE-2025-48946** (GHSA-3rxw-4v8q-9gq5, an HQC design flaw): liboqs 0.13.0 "Disabled HQC by default until a new security flaw is fixed" (PR #2122). 0.16.0 replaced HQC with the official 2025-08-22 implementation (PR #2407) and enabled it by default again, but no release note or advisory in the filed sources says CVE-2025-48946 is fixed. Status: not confirmed fixed. **CVE-2025-52473**: not confirmed fixed. The 0.14.0 mitigation ("Disabled compiler optimizations for HQC", commit 4215362) is not in 2966c35. 0.16.0 replaced the code with the official 2025-08-22 implementation, which compiles at normal optimisation. The CVE is scoped to "Clang 17-20 for optimizations above -O0" (GHSA-qq3m-rq9v-jfgm); our HQC build uses MSVC cl 19.52, outside that scope. No upstream statement confirms the new code is free of the issue. **Gate (owner, M2 plan):** before HQC-256 ships in Max (M3), confirm both CVEs are fixed in the pinned implementation; if either is not, stop and escalate to the Director as a blocker. HQC is not used by Standard, so M2 is not blocked. **M3 verdict (`docs/HQC-CVE-REVIEW.md`):** CVE-2025-52473 is **not confirmed fixed**. Commit 4215362's `-O0` lines were removed by #2407, and upstream's own constant-time records flag 19 secret-dependent branch sites in the HQC-5 code at 2966c35. For CVE-2025-48946 the mechanism is absent by code comparison, but there is no upstream statement. **Gate not cleared**: a blocker went to the Director, who took it to the owner, recommending option 3 (accept HQC in Max as an uncredited extra layer, with the risk documented). **Open** until the owner's answer: HQC keeps its slot in the format and code; no Max golden file is written; Max is not claimed ready to ship; the `-O0` patch is not added. |
| OI-6 | Patched vendored liboqs | `patches/liboqs-slhdsa-pr52.diff` = slhdsa-c PR #52 "Fix endianness detection when `__BYTE_ORDER__` is undefined (MSVC)", merge commit c950277256135e43338f1da4764b442cefe47adc, merged 2026-10-24. Fixes liboqs issue #2516 (open). Diff SHA-256 `7d4221217d0f166bddfee6068cfb9d44653628c413c98ac79c5f68015cf86e5a` (byte-identical to `https://github.com/pq-code-package/slhdsa-c/pull/52.diff`). Patched file `src/sig/slh_dsa/slh_dsa_c/plat_local.h`: before SHA-256 `ecf0489257d61907bc61a5138d528339d22674b197455727ad993a43ffeceaf4` (git blob f1bf1e3 = the PR's pre-image), after SHA-256 `affe337c8e750a208081ba14d518e63a4ba5c595b5c73d781c0a1261c0eefa8a` (blob d911eec = the PR's post-image). Applied by `scripts/vendor-liboqs-rust.sh` to `E:/tools/liboqs-rust-pr52` (a short path; liboqs paths exceed MAX_PATH under the workspace) and used through `[patch]`. Build check `evidence/m1/slhdsa-msvc-branch-check.txt`: on MSVC, `__BYTE_ORDER__` and `SLH_SYS_LITTLE_ENDIAN` are both undefined. PR #52 alone does not define `SLH_SYS_LITTLE_ENDIAN` (liboqs 0.17.0 gets that from a later slhdsa-c change to `slh_sys.h`, outside PR #52), so MSVC compiles PR #52's portable branch: `rev8_be32` reads bytes in memory order and is correct on any endianness. Unpatched, `rev8_be32(x)` is the identity macro. No big-endian or identity branch remains in the patched file. Drop the patch when liboqs ≥ 0.17.0 is adopted. |
| OI-7 | Mixed C runtimes | liboqs forces `/MT` on MSVC (`.CMake/compiler_opts.cmake:229`) while Rust and AWS-LC use `/MD`; the linker warns LNK4098. The KATs are unaffected. M2 should check that no memory allocated by one runtime is freed by the other (the safe oqs API copies into Rust-owned buffers), or align the runtimes. **M2:** the shipped Standard binary does not link liboqs, so OI-7 affects only pqmax-kat. It carries over to M3, when Max links liboqs. **Resolved (M3):** one static C runtime for everything; see "M3 decisions". |
| — | PBKDF2-HMAC-SHA-384/512 official vectors | **Closed (M2).** Wycheproof PbkdfTest 58/58 (SHA-384) and 58/58 (SHA-512), 0 failures, after the owner authorized Wycheproof as a vector source (2026-12-14). The M1 cross-check against RustCrypto pbkdf2 still runs. |
