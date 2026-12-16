# pqmax decision record (M1–M4)

M1 sets the libraries, their versions and their FIPS status, and records the known-answer gate. Evidence lives in `evidence/m1/`; vector provenance is in `tests/vectors/MANIFEST.md`; fetched sources are in the workspace's `research-inbox/cryptography/`. Director decisions cited by date are from the M1 thread, 2026-12-14.

Claim wording used throughout (owner, M2 plan): **"AWS-LC FIPS-branch 4.3.0 in FIPS mode; not a CMVP-validated configuration on this PC; ML-DSA-87 is not an approved service."** pqmax never writes "FIPS validated" or "CNSA 2.0 compliant" without that qualifier.

The Max-only algorithms claim no FIPS credit (see "Claim wording for Max").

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
| PBKDF2-HMAC-SHA-384 / SHA-512 | Standard / Max | aws-lc-rs 1.20.0 | AWS-LC FIPS-branch 4.3.0 | In the module (PBKDF on the certificates); not validated here | M1: ~~official vectors missing~~ *(superseded in M2: Wycheproof 58/58 + 58/58, see below)*; RFC 7914 SHA-256 vectors and a cross-check vs RustCrypto pbkdf2 0.13.0. **M2: Wycheproof PbkdfTest 58/58 (SHA-384) and 58/58 (SHA-512), 0 failures; the gap is closed** |
| Argon2id | Max | argon2 0.6.0 | pure Rust | Not FIPS (not an SP 800-132 KDF; PBKDF2 stays the final approved step, SPEC §6.3) | RFC 9106 §5.3 (and §5.1, §5.2) |
| Random numbers | both / Max | aws-lc-rs `rand`; Max adds the OS generator through `getrandom` 0.4.4 (`ProcessPrng`, the primitive behind BCryptGenRandom), mixed through SHA-512 (M3) | AWS-LC FIPS-branch 4.3.0 DRBG; Windows bcryptprimitives | DRBG in the module; not validated here. The mix claims no FIPS credit | No KAT (DRBG not reachable; not in SPEC §9.1). M3: two-source test `max_roundtrip.rs::rng_mixes_two_sources` |

Exact versions are locked in `Cargo.lock` (crates.io), except `oqs`/`oqs-sys`, which Cargo records as a path because of the OI-6 `[patch]`. Their revision pin is enforced by `scripts/bootstrap.ps1` (the canonical path since M2; OI-6), which checks liboqs-rust `7f4f8a7217b8c038a4236e106cfbe5268fd82816`, liboqs `2966c35b3b7691eda295d465b500673377250810` and the patch SHA-256, and by `pqmax-core/build.rs` and `pqmax-kat/build.rs`, which refuse a build against any other tree.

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

**Passphrase generation (M2: waited for a decision; resolved in M3-close).** `eff-wordlist` 1.0.3 (crates.io) is AGPL-3.0 and depends on `rand` 0.8, so it was not adopted. Fetching the list from eff.org was outside MISSION §3's allowed download sources, so the Director took it to the owner. The owner approved it (msg 275, see "M3-close decisions"), and generated passphrases are implemented there.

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

M3 evidence: `evidence/m3/`. Format: FORMAT.md §12–§16. HQC-256 is in Max as an uncredited extra layer, by owner decision (OI-5; "M3-close decisions").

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

**Max passphrases needed a key file in M3 (A14), superseded in M3-close (A17).** M3 refused a Max password recipient or Max keygen without `--keyfile` while the wordlist was pending. M3-close replaces this with the SPEC §3 rule (see "M3-close decisions").

**YubiKey.** It sits behind the `ChallengeResponse` trait, and the only implementation is a test double, "untested on hardware". `--yubikey` is refused (exit 4).

**CLI worker thread.** liboqs Classic McEliece-8192128 key generation overflowed the 1 MiB Windows main-thread stack (STATUS_STACK_OVERFLOW, measured). `pqmax` now runs each command on a thread with a 64 MiB stack (`std::thread::Builder`; no unsafe code, no linker flag).

**Measured work (A15).** One Max password-stanza derivation at the floor (Argon2id 2 GiB, t=4, p=4 → PBKDF2 600,000 → key file → KDF) took 6.91 s, with a peak working set of 2,054 MiB (whole process, PID recorded in `evidence/m3`) (superseded: unsourced; record figure 6.38 s, see M4 records). At M3 the exhaustive password-stanza flip run was estimated at about 2.5 h, under the 12 h threshold, and planned serialized at below-normal priority. **It was not run** (correction, M3-close: an earlier version of this line wrongly said that it had run). M3-close replaced it with the per-field run (part W).

**Evidence run in parts (M3; superseded).** At M3 the evidence was planned as parts A, S1–S2, P01–P12, W1–W3 and Z from one commit. Only part A (twice) and part Z ran; S1 was stopped twice by session teardowns (once by a Windows Update restart, msg 276); P and W never ran. That output is kept in `evidence/m3/superseded-8599e5f/` and `evidence/m3/superseded-0afd0a6/`. M3-close replaces the plan (see below).

**Claim wording for Max.** The FIPS claim is the Standard one (above). The Max-only algorithms (FrodoKEM, Classic McEliece, HQC, SLH-DSA, XChaCha20, XChaCha20-Poly1305, Serpent, Argon2id, KMAC256 from tiny-keccak, the XOR combiner and the RNG mix) claim no FIPS credit. For Max, the claim sentence is used exactly as above, with nothing added.

## M3-close decisions

Owner decisions, in the words of the notices from the human (mailbox, 2026-12-14):

- **msg 274, HQC gate:** "Owner decision on the HQC gate (owner's words, 2026-12-14: "Accept, document it"): option 3 is approved. Keep HQC-256 in Max as an extra key-exchange layer that claims no security credit. Add no -O0 patch. Write the risk into THREAT_MODEL.md, DECISIONS (OI-5) and the report: CVE-2025-52473 is not fixed (secret-dependent branches in decapsulation, liboqs lists it as not constant-time), and CVE-2025-48946 appears fixed by code comparison but is not confirmed upstream. The M4 report checks for an upstream fix again before closing. Max golden files and Max ship evidence may now proceed with HQC." (THREAT_MODEL.md is an M4 deliverable; the risk is in OI-5, `docs/HQC-CVE-REVIEW.md` and the M3 report.)
- **msg 275, EFF wordlist:** "Owner decision on the EFF wordlist (owner's words, 2026-12-14: "Allow it"): the one-time download is approved, with the safeguards the Director proposed. … Download eff_large_wordlist.txt once, from the EFF's own site (https://www.eff.org/dice links it), into a new empty folder. Use no other copy. Check that it has 7,776 lines, numbered 11111 to 66666. Pin its SHA-256 in MANIFEST.md and in research-inbox/cryptography/eff-wordlist/source.md. Embed it in pqmax-core with the attribution SPEC §7 requires. The tool makes no network access at runtime. Finish pqmax passphrase: 8 words for Standard, 10 for Max. Test it and mark R11 and R22 accordingly. The 20-character minimum for user-typed passphrases stays."
- **msg 277, test threads:** "Owner direction (2026-12-14): run the Max bit-flip tamper tests that use flip_bits_pub on 8 threads instead of 4. … This lifts the 4-worker cap for those test threads only. Everything else stays: below-normal priority, cargo -j 4, PIDs recorded, stop only recorded PIDs. The password-stanza parts W1-W3 stay at one Argon2id 2 GiB derivation at a time, run alone. Keep the evidence rule that every part comes from one code commit."
- **msg 280, Max flip scope (since replaced):** "Owner decision (2026-12-14), changing SPEC section 7 test 4 for the Max file only. The Max single-bit flip test no longer flips every bit. It now flips: (1) every bit of every byte outside the FrodoKEM-1344 and HQC-256 ciphertexts …; (2) every bit of the first and last 64 bytes of each FrodoKEM and HQC ciphertext; (3) every 7th bit of the rest of those two ciphertexts. Every flip must still be refused with no output file and no temp file left behind. The Standard file stays fully exhaustive, as done in M2. … Do not describe the Max run as exhaustive …"
- **Per-field rule (owner via the Conductor, 2026-12-14; replaces the msg 280 regions), as given in the M3-close plan:** "Max flip rule (owner via Conductor, 2026-12-14; replaces the msg 280 regions). Flip every bit of each numeric, length, count, type, version, flag and factor field. In every other field (salt, nonce, KEM ciphertext, EC point, wrapped key, signature, tag, MAC, chunk), flip 1 bit in its first byte, 1 in its last byte, and 2 at positions from a recorded fixed seed. Give exact counts per field, and do not call the run exhaustive."

What changed:

- **OI-5 accepted.** See the open-items table. `docs/HQC-CVE-REVIEW.md` now cites all 19 upstream suppressions by KEM function: keypair 5, enc 6, dec 8.
- **Wordlist and generated passphrases (A17).** The download is recorded in `research-inbox/cryptography/eff-wordlist/source.md` (SHA-256 `addd3553…903e`, 7,776 lines, 11111–66666). It is embedded in `pqmax-core/src/wordlist.rs`, pinned in `tests/vectors/MANIFEST.md`, and checked by a test. Rules (FORMAT.md §10 choices 9 and 12):
  - Standard: typed (20+ characters), or `--generate` (8 words).
  - Max without a key file: always a generated 10-word passphrase, shown once on the interactive terminal and never prompted for. A typed one is refused, even 10 EFF words, and so is redirected output.
  - Max with `--keyfile`: typed (20+ characters), or `--generate`.
  - `pqmax passphrase`: 8 words by default, 10 with `--profile max`.
  - Tests: `crates/pqmax-core/tests/passphrase.rs`.
- **Max golden files** written in `tests/golden/max/` (MANIFEST.md lists sizes, SHA-256 and the fingerprint). One signing key pair serves as both recipient and signer, to avoid a second 2.9 MB key pair. Byte-exact decryption and layout tests are in `max_roundtrip.rs`.
- **Per-field Max flips** (`max_tamper.rs`; plan and counts in `evidence/m3/summary.md`):
  - Each file's field map comes from the FORMAT.md layout; `field_map_tiles_every_file` proves it tiles the file with no gap or overlap.
  - Fixed seed `0x50514D4158334346` ("PQMAX3CF", SplitMix64) for the bulk-field positions.
  - Each part runs one test: P (public-key file), S (signed file, signature-block fields included) and W (password file).
  - P and S use 8 threads (msg 277) with in-memory test keys, so no Argon2id runs in the parallel section (A18). W uses one thread, one Argon2id derivation at a time.
  - The Standard exhaustive M2 run stands unchanged.
- **Evidence from one code commit (msg 277, M3-close plan).** Parts A, S, P, W and Z, each in its own bounded run, are appended to `evidence/m3/test-results.txt`. The part script refuses any other HEAD. A part stopped by a teardown is set aside and rerun whole.
- **OI-7 addition: the pqmax.exe ↔ AWS-LC FIPS DLL boundary.**
  - pqmax.exe and the DLL each link their own static C runtime, so each has its own heap.
  - aws-lc-rs 1.20.0 keeps every DLL allocation in a `ManagedPointer` whose `Drop` calls the matching AWS-LC `*_free` inside the DLL (`src/ptr.rs`), and copies outputs into Rust-owned buffers (`src/cbb.rs`). No memory crosses to the other heap to be freed.
  - `runtime_boundary.rs::fips_dll_buffers_are_allocated_and_freed_on_the_same_side` exercises seal/open, KEM encapsulate/decapsulate and sign/verify.
  - The WS2_32 import is explained in `evidence/m3/fips-dll-boundary-and-ws2_32.txt`: only AWS-LC's `bio/socket.c`, `connect.c`, `dgram.c` and `socket_helper.c` reference Winsock, and pqmax.exe imports none of their functions and no `BIO_*` function.
- **CLI test change.** `crates/pqmax-cli/tests/cli.rs` previously expected `pqmax passphrase` to exit 4; it now expects 8 words.

## M4 decisions

M4 evidence: `evidence/m4/`. Final report: `reports/final-report.md`. Code commits: fuzz entry points `8b44a5d`, code freeze F `1ecc4ff`, and F2 `fb1ba29`. F2 fixes two CLI tests that matched a phrase the 60-column wrap now splits; it changes test files only. Every M4 evidence part comes from F2; the earlier part A at F, with its one failure, is kept in `evidence/m4/superseded-1ecc4ff/`.

**The owner's words on the per-field rule (M4 authorization).** ~~That text was not among the Engineer's M4 inputs.~~ *Superseded in M4 records:* the owner's words are now quoted verbatim under "M4 records" (a), A20.

**Fuzzing worker cap (owner, M4).** Fuzzing may use **at most 8 workers**, with workers × `-rss_limit_mb` ≤ 8 GiB. For fuzzing only, this replaces the 4-worker limit in SPEC §9.6 and in the mission rules. Every other heavy-job rule stays: below-normal priority, cargo `-j 4`, PIDs recorded, and only recorded PIDs stopped. No fuzz run overlapped a benchmark, an Argon2id derivation or a flip part.

**Fuzz harness and the unsafe-code rule (A19; SPEC §8 departure for a non-shipped test harness, for owner confirmation).**
- All fuzz logic is in `pqmax_core::fuzz` (`crates/pqmax-core/src/fuzz.rs`), safe code under the crate's `#![forbid(unsafe_code)]`. It is compiled only with the `fuzzing` feature, which pqmax-cli never enables.
- `pqmax/fuzz` is a cargo-fuzz crate with its own `[workspace]`. It is not a member of the shipped workspace, never shipped and never built by `cargo test`. Each `fuzz_target!` body is one call into `pqmax_core::fuzz`.
- **Compile check:** `#![forbid(unsafe_code)]` at the root of each target **compiles** (nightly 1.102.0-nightly a27f10be2, libfuzzer-sys 0.4.13; output in `evidence/m4/fuzz-stats.md`). So the `deny`/`allow` exception was not needed, and the fuzz crate carries `forbid` like every other crate.
- What remains to confirm: the `fuzz_target!` macro expands, inside libfuzzer-sys, to a `#[no_mangle] extern "C" fn rust_fuzzer_test_input` entry point. The `unsafe_code` lint does not report code generated by an external macro. No `unsafe` is written by hand anywhere.
- libfuzzer-sys =0.4.13 is a new dependency of the fuzz crate only. It is the harness the mission names (cargo-fuzz, MISSION §3; SPEC §9.6). It is not in the shipped tree.
- The departure is recorded for the owner's confirmation. If the owner rejects it, `pqmax/fuzz` and the `fuzzing` feature can be removed without touching the shipped product.

**Fuzzing on Windows MSVC: AddressSanitizer.** `cargo fuzz build -s none` fails to link on MSVC (LNK2001 `__start___sancov_pcs` / `__stop___sancov_pcs`): on Windows those section markers come from the sanitizer runtime. The targets are therefore built with the default `-s address`, which links MSVC's `clang_rt.asan_dynamic-x86_64.dll` (VS 14.52). The run is coverage-guided libFuzzer (inline 8-bit counters, PC table, trace-compares) over the Rust code. The C libraries (AWS-LC, liboqs) are linked uninstrumented. The fuzz binaries use the static C runtime like the shipped build, plus a 64 MiB main-thread stack (`/STACK`, harness only), because liboqs Classic McEliece needs more than 1 MiB. libFuzzer's `-fork` job files go to `E:\tools\pqmax-fuzz\tmp`, not `%TEMP%` on C:.

**Fuzz identities (test data only).** `tests/fuzz/identity-standard.bin` and `identity-max.bin` are unencrypted test key pairs, written once by `examples/make_fuzz_seeds.rs`. They are embedded only in the `fuzzing` build. The decrypt target opens public-key stanzas with them. Password stanzas are parsed and bounds-checked but never derived: the target asserts after every input that the password-KDF counter (Argon2id or PBKDF2) is 0.

**`cargo deny` (`deny.toml`).**
- `licenses`, `bans` and `sources` are clean offline (`cargo deny --offline check licenses bans sources`, after `cargo fetch --locked` from crates.io).
- Licence allow-list: Apache-2.0, BSD-3-Clause, CC0-1.0, ISC, MIT, MIT-0, OpenSSL, Unicode-3.0, Unlicense. Each entry is justified in `deny.toml`.
- Duplicate versions warn, with no skips. They are all build-time tools: bindgen, prettyplease, syn and shlex.
- Network crates, `serde`, `serde_derive` and `aws-lc-sys` are banned. `serde_json` and `serde_core` are allowed only under pqmax-kat.
- Sources: crates.io only. `oqs`/`oqs-sys` resolve to the vendored path tree (OI-6).
- **Advisories (owner, msg 287):** the RustSec advisory database was fetched once, with `cargo deny fetch db`, into `E:\tools\cargo-home\advisory-dbs\advisory-db-3157b0e258782691`, at commit `e38d1f9528843c0beafa140dfd9f646e74728dec` (2026-12-14T17:45:40-07:00). `cargo deny --offline check` (all four checks) then reports `advisories ok, bans ok, licenses ok, sources ok` (exit 0). Nothing else was downloaded again.

**CLI output width (60 columns).** Normal and error output wrap at 60 columns: values have a 12-space hanging indent, and the cause and remedy a 10-space indent. Help wraps to `COLUMNS` if it is set, to the console width (clap, at most 100) on a terminal, and to 60 columns when redirected. These lines are never wrapped, because copying them must stay exact:
- the 128-hex fingerprint;
- a path longer than the line;
- a generated passphrase;
- `inspect --json` (machine output).

Test: `cli.rs::normal_and_error_output_fit_60_columns`. Three tests that match long phrases (`max_roundtrip.rs::cli_max_round_trip`, `passphrase.rs::cli_max_typed_passphrase_rules`) undo exactly the CLI's 12-space hanging indent before matching. The phrases they check are unchanged.

**SPEC §7 departures (CLI flags SPEC §7 does not name), with reasons:**

| Command | Flag | Reason |
|---|---|---|
| decrypt | `--signer <pub>` | The signature block holds only the signer's fingerprint (SPEC §6.6), so the verifying key must come from the user (Director, M2/M3; FORMAT.md §10 choice 1) |
| keygen, encrypt | `--generate` | SPEC §3 asks for generated passphrases. This makes pqmax generate one (8 words Standard, 10 Max) and show it once (FORMAT.md §10 choice 9) |
| encrypt | `--sign-keyfile <F>` | The Max `--sign` key is a Max secret-key file, which may need its key-file factor to open |
| encrypt | `--sign-passphrase-file <F>` | Passphrase of the `--sign` key from a file, for automation and tests. The console prompt stays the default |
| encrypt | `--profile standard\|max` | SPEC: "the profile follows the recipients". A passphrase-only file has no recipient key to follow, so the profile must be given (default Standard). With keys, a contradicting `--profile` is refused |
| passphrase | `--profile standard\|max` | Sets the default and minimum word count (8 or 10) |
| decrypt | `--keyfile <F>` | Max: the key-file factor of the `-i` key or of a `--password` stanza (SPEC §6.3). SPEC §7 names `--keyfile` only on encrypt |
| keygen | `--keyfile <F>` | Max: the key-file factor of the new secret-key file (SPEC §3: a typed Max passphrase only with a key file) |
| keygen, encrypt, decrypt | `--yubikey` (refused, exit 4) | SPEC §7 names it on encrypt. The factor exists only as a test double, "untested on hardware", so every command refuses it |
| keygen, encrypt, decrypt | `--passphrase-file <F>` | Reads a passphrase from a file instead of the console (automation and tests). Never a command-line argument |
| keygen | `-o, --out <base>` | Names the two output files (`<base>.pub`, `<base>.key`) |
| inspect | `--json` | Machine-readable output (CLI standard) |
| (all) | `--no-color` (and `NO_COLOR`) | Colour control (CLI standard) |

**HQC upstream recheck (OI-5, M4).** No upstream fix is confirmed. liboqs 0.17.0 moved HQC to v5.1.0, which is not interoperable with the pinned v5.0. `hqc.yml` on main still has `no-secret-dependent-branching-checked-by-valgrind: false`. Open issue #2727 tracks further, unpublished constant-time findings. The pin is unchanged and no `-O0` patch was added. Details: `docs/HQC-CVE-REVIEW.md`, "M4 upstream recheck".

**Owner decisions for the rest of M4 (msg 290, relaying msgs 285–289; the owner's words, through the Conductor, 2026-12-14):**

> 1. Logo (msg 285): do not use the owner's banner file. Make the README logo with Codex $imagegen, as the Graphic Design skill's "Logo prompt" section says, using its prompt verbatim, line break included: … At most 4 generations, with OPENAI_API_KEY unset. Keep the prompt file, events.jsonl and every original. Commit the selected image unchanged under docs/assets/ and put it first in README.md. If generation fails in the worker, report exactly what failed. Do not draw a logo instead.
> 2. Order (msg 286): fuzzing is done. Next come README.md (logo, title, purpose, static Shields badges, a Dependencies section listing every direct crate with its locked version, AWS-LC FIPS 4.3.0, liboqs at the pinned revision with the PR 52 patch, the EFF wordlist and the build tools with versions), THREAT_MODEL.md and the documentation fixes. Commit them as one commit whose message starts with "M4 docs:". The Conductor pushes it; seats never push.
> 3. Audit (msg 287): fetch the RustSec advisory database once, into E:\tools\cargo-home, and record its commit. Then run cargo deny check; everything else runs --offline. Download no toolchain, crate or source again.
> 4. Benchmarks (msg 288): reuse the measured figures already in evidence/m2 and evidence/m3, each labelled with its commit. Measure only Max key generation (3 runs, below-normal priority) and any SPEC item that has no figure.
> 5. No clean clone (msg 289). In its place, at the final commit: git status --porcelain is empty, there are no untracked files, the README dependencies match Cargo.lock and cargo deny, and the external build paths are documented. Record the owner's decision; the last clean-clone proof is bf3f5d7.

How they were applied:
- **Logo:** one Codex `$imagegen` generation (of at most 4) was selected and committed unchanged as `docs/assets/pqmax-logo.png`. Its prompt, events and provenance are in `docs/assets/logo-generation/`. The owner then replaced it in the README with their own banner (`docs/assets/Post-Quantum Encryption Editorial Banner.png`, 7f3cbd4) and had the generated logo removed from the tree; it stays in the history at 193ac79.
- **Benchmarks:** `evidence/m4/benchmarks.md` reuses the M2 (`da09347`, `cd06bee`) and M3 (`bf3f5d7`) figures, plus the 1 GiB round trips of part A at F. Only Max key generation is newly measured.
- **Clean clone:** replaced by the checks of item 5 at the final commit (`evidence/m4/clean-clone-transcript.txt`). The last clean-clone proof is M3's, at `bf3f5d7` (`evidence/m3/clean-clone-transcript.txt`). This supersedes plan step 11 and validation item "clean clone of the final commit" (owner).
- **Publishing:** seats never push. The Conductor pushes the "M4 docs:" commit. Publishing remains the owner's decision, with an export-control review first.

**Repository SPEC.md.** Its LF content differs from the loading-dock SPEC.md (SHA-256 `1685a3ab…d981`) only by the labelled repository note at §9 item 4 (`diff --strip-trailing-cr`: one added line, 163a164; output in `evidence/m4/lint-deny-tree.txt`). The working copy has CRLF line endings from git's checkout.

## M4 records

Documentation-only close-out. It is one commit on top of `193ac79`, changing only this file and FORMAT.md; the final report sits outside the repository. No code changed. The test, KAT, fuzz and deny evidence at F2 `fb1ba29` is reused unchanged.

**(a) A20: the owner's words on the per-field Max flip rule** (Conductor chat, 2026-12-14; quoted by the Director, verbatim):

> "So if there's 9 fields that need to be tested, wouldn't that just be 9 flips in the field? And even if you wanted to double it and, pick 2 random places inside those fields, like that's only 18 flips."

> "I don't have to flip 256 bits to know that my program is working."

> "I've addressed my concerns. What would you do to achieve the same type of security and integrity?"

The answer to the last question is the per-field rule quoted under "M3-close decisions":
- every bit of each numeric, length, count, type, version, flag and factor field;
- in every other field, 1 bit in its first byte, 1 in its last byte and 2 seeded positions.

It replaces the msg 280 regions, including the planned W1–W3 password-stanza parts. These words replace the earlier note in "M4 decisions" that said the wording was unavailable.

**(b) Owner messages in M4** (2026-12-14, through the Conductor):

| Msg | Decision | Effect |
|---|---|---|
| 287 | Fetch the RustSec advisory database once into `E:\tools\cargo-home`, record its commit, then run `cargo deny check`; everything else offline | advisory-db `e38d1f9528843c0beafa140dfd9f646e74728dec`; all four deny checks clean |
| 288 | Reuse the M2/M3 benchmark figures; measure only Max key generation (n = 3) and any SPEC item without a figure | `evidence/m4/benchmarks.md`; Max key generation 12.13 / 67.75 / 12.46 s at F2 |
| 289 | No clean clone in M4; final-commit checks instead | the last clean-clone proof is `bf3f5d7` (133 passed, `evidence/m3/clean-clone-transcript.txt`); checks in `evidence/m4/clean-clone-transcript.txt` |
| 290 | The M4 order: logo by Codex `$imagegen`, README and documents in one "M4 docs:" commit, audit, benchmarks, no clean clone | done at `193ac79` |
| 293 | Use the owner's banner as the README image | **withdrawn**; no action taken in this repository |
| 294 | The owner's banner (`7f3cbd4`) is the README image. The generated logo was removed from the tree at the owner's request (`62d4c7d`) and stays in history at `193ac79` | both commits are on GitHub **as reported by the Conductor**. This workspace does not hold them, so they are recorded, not verified |

**(c) HQC (msg 274).**
- HQC-256 stays in Max as an extra key-exchange layer that claims no security credit.
- CVE-2025-52473 is not confirmed fixed (upstream recheck 2026-12-14): the M4 recheck found no fix (`docs/HQC-CVE-REVIEW.md`).
- No `-O0` patch was added.
- No algorithm is dropped: Classic McEliece-8192128 also stays (OI-4).

**(d) Wycheproof as a vector origin.**
- C2SP/wycheproof @ `c0cfeee0654850a5f407628a00381e6e685227cd`, 22 files with blob hashes in `tests/vectors/MANIFEST.md`.
- Wycheproof is not one of MISSION §3's named origins (NIST, IETF, the algorithm teams). It was added in M2 (2026-12-14) after the owner authorized it as a vector source, through the owner's delegate and the Director; see the M2 "Wycheproof" entry and OI table above.
- Result: PBKDF2-HMAC-SHA-384 58/58 and PBKDF2-HMAC-SHA-512 58/58, 0 failures; 27 Wycheproof rows, 3,846 cases passed at F2.
- The M1 "official vectors missing" wording in the Algorithms table is marked **superseded** in place.

**(e) Departures, with reason and authority:**

| Departure | Reason | Authority |
|---|---|---|
| No `secrecy` crate (R13 lists "zeroize, secrecy, subtle"). `Cargo.lock` has no `secrecy` entry (checked at `193ac79`, workspace and fuzz lock files) | Secrets live in `zeroize::Zeroizing` types, which wipe on drop and cover SPEC §8's "Zeroizing/Secret types" rule. `secrecy` would only add a wrapper for redacted `Debug`; R13 also asks for the fewest crates that cover the table | Engineer choice, recorded as an R13 library departure; accepted by the Conductor (owner delegate), 2026-12-14 |
| `--passphrase-file <F>` on keygen, encrypt and decrypt | Reads a passphrase from a file for automation and tests; never a command-line argument | SPEC §7 addition (Engineer; listed in "M4 decisions") |
| `inspect --json` | Machine-readable output (CLI standard) | SPEC §7 addition (Engineer) |
| Fuzzing ran 8 workers × 1 GiB (MISSION §5 and SPEC §9.6 say at most 4 workers) | Time box: five 30-minute targets | **Owner.** The owner said "Use 8 threads" (relayed as msg 277), and the Conductor's M3-accept decision carried it into M4 as "Heavy jobs: ... Fuzzing uses at most 8 workers." (This replaces the earlier wording here that msg 277 covered the flip-test threads only.) |
| OS randomness via `ProcessPrng` (getrandom 0.4.4) instead of a direct BCryptGenRandom call | A direct call needs unsafe code, which every pqmax crate forbids; ProcessPrng is the primitive behind BCryptGenRandom | Engineer; FORMAT.md §10 choice 14; accepted by the Conductor (owner delegate), 2026-12-14 |
| Static C runtime everywhere (the M3 plan preferred `/MD`) | liboqs hard-codes `/MT`; `/MD` would need a vendored CMake edit beyond the PR #52 patch scope | Engineer within the M3 plan; OI-7; accepted by the Conductor (owner delegate), 2026-12-14 |
| `--signer <pub>` is mandatory to decrypt a signed file | The signature block holds only the signer's fingerprint (SPEC §6.6) | Director (confirmed M2/M3) |
| At most 4 password stanzas per file | Bounds hostile key-derivation work | Director, msg 270 (FORMAT.md §10 choice 7) |

**(f) A19: awaiting owner confirmation.**
- The fuzz harness `pqmax/fuzz` is never shipped and never built by `cargo test`.
- It carries `#![forbid(unsafe_code)]` in every target, and that compiles.
- The `libfuzzer-sys` `fuzz_target!` macro still generates one `#[no_mangle] extern "C"` entry point (`rust_fuzzer_test_input`) inside the external macro.
- The harness is unchanged. It is recorded as **awaiting owner confirmation**.

**(g) Claim sentence**, used exactly: "AWS-LC FIPS-branch 4.3.0 in FIPS mode; not a CMVP-validated configuration on this PC; ML-DSA-87 is not an approved service."

**Max unlock figure (one figure for the record).** One Max password-stanza derivation at the floor (Argon2id 2 GiB, t = 4, p = 4 → PBKDF2-HMAC-SHA-512 600,000 → key file → KDF) took **6.38 s, peak working set 2,054 MiB** (measured at F2 `fb1ba29`, test PID 24944, `evidence/m4/test-results.txt:63`). The other figures in these records:

| Figure | Commit | Source |
|---|---|---|
| 6.07 s (the figure in owner msg 288) | M3 `bf3f5d7`, PID 6732 | `evidence/m3/test-results.txt:54` |
| 6.89 s | `0afd0a6`, PID 33344 | `evidence/m3/superseded-0afd0a6/test-results.txt:55` |
| 7.06 s | `8599e5f`, PID 32820 | `evidence/m3/superseded-8599e5f/test-results-part-A.txt:55` |
| 6.91 s | — | quoted in A15 above and in FORMAT.md §16.3, but no tracked evidence line holds it. It is unsourced, and A15 is superseded by the F2 figure |

The spread of 6.07–7.06 s is interpreted as run-to-run variation of the same derivation on this PC (an interpretation, not a measurement).

**Owner-delegate facts (2026-12-14, amendment of the M4 records commit; recorded as written):**
- **8 fuzz workers authorized.** The owner said "Use 8 threads" (relayed as msg 277), and the Conductor's M3-accept decision carried it into M4 as "Heavy jobs: ... Fuzzing uses at most 8 workers."
- **Three departures accepted by the Conductor as delegated engineering choices:** `zeroize::Zeroizing` in place of `secrecy`; `ProcessPrng` (getrandom 0.4) in place of a direct BCryptGenRandom call; the static CRT (OI-7). The approver cells in (e) say so.
- **GitHub (as stated by the owner's delegate, 2026-12-14; not verified from this workspace, which does not hold these commits):** `NetwCodeProjects/pqmax` is public, and the owner chose to keep it public. Release `v0.2.0-rc1` is a public pre-release tagged at `98ee606`, built from code `fb1ba29`. Owner and Conductor README commits sit on top: `7f3cbd4`, `62d4c7d`, `98ee606`, `f59fb33`, `f15cf70`, `e9e1364` and `4b61b45`.
- **Awaiting the owner:** A19 (fuzz harness `forbid(unsafe_code)` and the macro-generated entry point); the repository licence; the 4 tracked user-path files (`evidence/m1/build-awslc-fips.log`, `docs/assets/logo-generation/README.md`, `events.jsonl`, `stderr.txt`); the export-control review.

## Post-M4 usability changes (owner, 2026-12-15)

The owner asked for a simpler first run. No cryptography and no byte format changed; the golden files still decrypt (CLI tests).

| Change | Why | Test |
|---|---|---|
| `keygen` without `--profile` asks "Profile: max or standard? [max]"; without `--sign` or `--no-sign` it asks "Add a signing key? [y/N]". With no console on standard input it uses Max and no signing keys. | `.\pqmax.exe keygen` is enough to start. Max is the default because it is the strongest profile. | `simple_flow_defaults`, `keygen_answers_and_their_defaults`, `flags_answer_the_keygen_questions` |
| `encrypt` without `-o` writes `redacted.pqx` in the current folder, then `redacted-2.pqx`, `redacted-3.pqx` … It never overwrites. | A name taken from the input would show on disk what the encrypted file holds. | `simple_flow_defaults` |
| Help names the arguments plainly: `<KEY FILE>`, `<ENCRYPTED FILE>`, `<PUBLIC KEY>`, `<FILE>`. | The owner found `<in>` and `<pub>` unclear. | `simple_flow_defaults` |
| A generated passphrase is shown set apart: a blank line, a heading, the words indented on two balanced lines (single spaces, as typed), and a short note. | The owner found the old one-line display a run-on. | `passphrase_is_set_apart_on_balanced_lines` |
| On a console, every slow step prints a progress line on stderr (dots every half second, then `done (N s)`): key generation, Argon2id/PBKDF2 locking and unlocking, encrypting, decrypting. Nothing is printed when stderr is redirected. | Max key generation and Argon2id take several seconds with no sign of progress. | `signing_keys_default_to_pqmax_with_sig` (no progress when redirected); console look checked by hand |
| Without `-o`, keys with signing keys are named `pqmax-with-sig.pub` / `.key`; keys without, `pqmax.pub` / `.key`. | The name shows which key signs. | `signing_keys_default_to_pqmax_with_sig`, `signing_keys_get_their_own_default_name` |
| The README keeps the questions, a three-step walkthrough and a list of documents. Build, usage, deployment and dependency details moved to `docs/BUILD.md`, `docs/USAGE.md` and `docs/DEPLOYMENT.md`. | A shorter README. | — |

## Key detection in .\keys (owner, 2026-12-15; development/key-detection)

Plan: [docs/plans/key-detection.md](plans/key-detection.md). No byte format changed; the golden files still decrypt (CLI tests).

| Change | Why | Test |
|---|---|---|
| Plain `pqmax keygen` writes `keys\pqmax.*` (or `keys\pqmax-with-sig.*`), creating `keys`. Any option keeps the old behaviour (current folder or `-o`). | One place for your keys; encrypt and decrypt find them there. | console check by hand (a Max keygen needs a console) |
| encrypt without `-r`/`--password` uses the public key in `.\keys`; decrypt without `-i`/`--password` offers the secret key there (`[Y/n]`, then a path, Enter cancels). Several keys: a numbered list on a console, a refusal in a script. Every key used is printed with its path. | The owner's flow: `encrypt <file>`, `decrypt <file>`. Never silent. | `keys_folder_detection_without_a_console`; prompts checked by hand |
| Only `.\keys` is read: not subfolders, not the input file's folder; links are skipped. | A key that arrives next to a file must not be picked up. | `keys_folder_detection_without_a_console` |
| On a console, encrypt asks `Sign with keys\…key? [y/N]` when `.\keys` holds a signing key of the file's profile and `--sign` is not given. Scripts never sign without `--sign`. | Signing is the owner's choice per file; the default is no. | `keys_folder_detection_without_a_console` (no console, no signing) |
| **Core:** `decrypt_file_signers` / `decrypt_stream_signers` take several candidate signer keys and verify with the one whose fingerprint the (encrypted) signature block names; none matching is refused. `decrypt_file` / `decrypt_stream` are unchanged wrappers. The mismatch message no longer names `--signer`. | decrypt without `--signer` checks the signing keys in `.\keys`. | `signed_file_with_several_candidate_signers` (Standard and Max) |
| `e` and `d` are short names for `encrypt` and `decrypt` (also `E`, `D`). | Owner's request. | `keys_folder_detection_without_a_console` |
| The generated passphrase is one line from the left edge, then "Write it down now. Type the words with single spaces." | The two-line, indented display let a copied passphrase pick up extra spaces; a typed-back passphrase then failed (owner's test, exit 6). | `passphrase_is_one_line_set_apart` |
| Finished progress lines are rewritten so every `done` starts in the same column. | Owner asked for aligned output. | console checked by hand |
| A secret key that does not open says "wrong passphrase for <key>" (or "or key file"), still exit 6. | The old text spoke of recipient stanzas while unlocking a key. | `keys_folder_detection_without_a_console` |
| Colour on a console only (stdout and stderr each checked), off with `--no-color`/`NO_COLOR`: questions cyan, passphrase bold green (owner's choice), labels and dots grey, key paths blue, done/verified green, failures red, error causes yellow. Colour codes never change the words, spacing or wrapping. | Owner asked for colour. | `colour_rules_and_column_width`, `colour_marks_and_blocks_keep_the_text`, `passphrase_is_one_line_set_apart` |

The core decrypt path changed, so the 440-million-run fuzz result of RC 1 no longer covers this branch; a fuzz run is due before it reaches `main`.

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
| OI-5 | HQC CVE-2025-52473 and CVE-2025-48946 | **CVE-2025-48946** (GHSA-3rxw-4v8q-9gq5, an HQC design flaw): liboqs 0.13.0 "Disabled HQC by default until a new security flaw is fixed" (PR #2122). 0.16.0 replaced HQC with the official 2025-08-22 implementation (PR #2407) and enabled it by default again, but no release note or advisory in the filed sources says CVE-2025-48946 is fixed. Status: not confirmed fixed. **CVE-2025-52473**: not confirmed fixed. The 0.14.0 mitigation ("Disabled compiler optimizations for HQC", commit 4215362) is not in 2966c35. 0.16.0 replaced the code with the official 2025-08-22 implementation, which compiles at normal optimisation. The CVE is scoped to "Clang 17-20 for optimizations above -O0" (GHSA-qq3m-rq9v-jfgm); our HQC build uses MSVC cl 19.52, outside that scope. No upstream statement confirms the new code is free of the issue. **Gate (owner, M2 plan):** before HQC-256 ships in Max (M3), confirm both CVEs are fixed in the pinned implementation; if either is not, stop and escalate to the Director as a blocker. HQC is not used by Standard, so M2 is not blocked. **M3 verdict (`docs/HQC-CVE-REVIEW.md`):** CVE-2025-52473 is **not confirmed fixed**. Commit 4215362's `-O0` lines were removed by #2407, and upstream's own constant-time records flag 19 secret-dependent branch sites in the HQC-5 code at 2966c35. For CVE-2025-48946 the mechanism is absent by code comparison, but there is no upstream statement. **Gate not cleared**: a blocker went to the Director (msg 272), who took it to the owner (msg 273), recommending option 3. **Accepted, uncredited, M4 upstream recheck** (owner, msg 274: "Accept, document it"): HQC-256 stays in Max as an extra key-exchange layer that claims no security credit, with no `-O0` patch. The M4 report checks for an upstream fix again before closing. The interim instruction not to write Max golden files came from the Director's interim plan (msg 273, relayed as fact 223c637c); it ended with msg 274, and the Max golden files were written in M3-close. |
| OI-6 | Patched vendored liboqs | `patches/liboqs-slhdsa-pr52.diff` = slhdsa-c PR #52 "Fix endianness detection when `__BYTE_ORDER__` is undefined (MSVC)", merge commit c950277256135e43338f1da4764b442cefe47adc, merged 2026-10-24. Fixes liboqs issue #2516 (open). Diff SHA-256 `7d4221217d0f166bddfee6068cfb9d44653628c413c98ac79c5f68015cf86e5a` (byte-identical to `https://github.com/pq-code-package/slhdsa-c/pull/52.diff`). Patched file `src/sig/slh_dsa/slh_dsa_c/plat_local.h`: before SHA-256 `ecf0489257d61907bc61a5138d528339d22674b197455727ad993a43ffeceaf4` (git blob f1bf1e3 = the PR's pre-image), after SHA-256 `affe337c8e750a208081ba14d518e63a4ba5c595b5c73d781c0a1261c0eefa8a` (blob d911eec = the PR's post-image). Applied by `scripts/bootstrap.ps1` to `E:/tools/liboqs-rust-pr52` by default (a short path; liboqs paths exceed MAX_PATH under the workspace) and used through `[patch]`. **Canonical patch path (M4): `scripts/bootstrap.ps1`.** It clones the two pinned commits into a new folder, checks the patch, pre-image and post-image SHA-256s, applies the patch, refuses any other existing tree, and writes `.cargo/config.toml`. The M1 tool `scripts/vendor-liboqs-rust.sh` is superseded and was moved, not deleted, to `scripts/superseded/` (see its README). Build check `evidence/m1/slhdsa-msvc-branch-check.txt`: on MSVC, `__BYTE_ORDER__` and `SLH_SYS_LITTLE_ENDIAN` are both undefined. PR #52 alone does not define `SLH_SYS_LITTLE_ENDIAN` (liboqs 0.17.0 gets that from a later slhdsa-c change to `slh_sys.h`, outside PR #52), so MSVC compiles PR #52's portable branch: `rev8_be32` reads bytes in memory order and is correct on any endianness. Unpatched, `rev8_be32(x)` is the identity macro. No big-endian or identity branch remains in the patched file. Drop the patch when liboqs ≥ 0.17.0 is adopted. |
| OI-7 | Mixed C runtimes | liboqs forces `/MT` on MSVC (`.CMake/compiler_opts.cmake:229`) while Rust and AWS-LC use `/MD`; the linker warns LNK4098. The KATs are unaffected. M2 should check that no memory allocated by one runtime is freed by the other (the safe oqs API copies into Rust-owned buffers), or align the runtimes. **M2:** the shipped Standard binary does not link liboqs, so OI-7 affects only pqmax-kat. It carries over to M3, when Max links liboqs. **Resolved (M3):** one static C runtime for everything; see "M3 decisions". |
| — | PBKDF2-HMAC-SHA-384/512 official vectors | **Closed (M2).** Wycheproof PbkdfTest 58/58 (SHA-384) and 58/58 (SHA-512), 0 failures, after the owner authorized Wycheproof as a vector source (2026-12-14). The M1 cross-check against RustCrypto pbkdf2 still runs. |
