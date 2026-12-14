# M2 evidence summary (Standard profile)

- Code commit: `01d2b6c` (adds the 4-password-stanza limit). The test-results, lint and cargo-tree files were generated at `cd06bee6108c4162c4a62c2179bf33208c627caa`, whose code is identical to `01d2b6c`; later commits change documents and evidence only. The earlier run at `da09347` is kept in `superseded-da09347/`.
- Benchmarks, CLI captures and the certified-module check were measured at `da09347`. The only code change since is the password-stanza limit, which does not touch those paths.
- Cryptographic module: AWS-LC FIPS-branch 4.3.0 in FIPS mode; not a CMVP-validated configuration on this PC; ML-DSA-87 is not an approved service.
- Every number is **measured** on this PC unless it is marked estimated or cited.

| File | What it holds |
|---|---|
| `test-results.txt` | Every test in the workspace, with result lines (`scripts/m2-evidence.ps1`; header records the commit, machine, caps and command) |
| `lint.txt` | `cargo fmt --check` and `cargo clippy -D warnings` for pqmax-core and pqmax-cli |
| `cargo-tree.txt` | Dependency tree of the shipped crates; aws-lc-rs features; forbidden-crate and `unsafe` checks |
| `clean-clone-transcript.txt` | Clean clone of `da09347`, bootstrap with new vendor and target folders, full `cargo test` (passed) |
| `clean-clone-transcript-cd06bee.txt` | The same proof repeated at `cd06bee` (§7) |
| `clean-clone-attempt1-transcript.txt` | First clean-clone attempt (failed on a CRLF bug in the new build check; kept as found) |
| `certified-module-check.txt` | AWS-LC FIPS 3.1.0 check (OI-2) |
| `cli-captures.txt` | CLI help, normal runs, failures and redirected output at 120 and 60 columns, with NO_COLOR and --no-color |
| `benchmarks.txt` | keygen, unlock, 1 GiB encrypt and decrypt |

## 1. Per-suite counts (`test-results.txt`; `cargo test --release -j 4 --workspace -- --test-threads=1`, below-normal priority)

| Crate | Test binary | Tests passed / failed | Time (measured) |
|---|---|---:|---:|
| pqmax-cli | `tests/cli.rs` | 7 / 0 | 19.3 s |
| pqmax-core | `tests/standard_roundtrip.rs` | 15 / 0 | 15.6 s |
| pqmax-core | `tests/standard_tamper.rs` | 10 / 0 | 252.5 s |
| pqmax-kat | `tests/api_probe.rs` (M1) | 3 / 0 | 0.1 s |
| pqmax-kat | `tests/cross_checks.rs` (M1) | 2 / 0 | 1.4 s |
| pqmax-kat | `tests/kat_awslc.rs` (M1) | 22 / 0 | 153.1 s |
| pqmax-kat | `tests/kat_oqs.rs` (M1) | 7 / 0 | 123.9 s |
| pqmax-kat | `tests/kat_rustcrypto.rs` (M1) | 9 / 0 | 0.3 s |
| pqmax-kat | `tests/m2_wycheproof_mldsa.rs` (M2) | 17 / 0 | 6.8 s |
| **total** | | **92 / 0** | wall time 588 s, exit status 0 |

The M1 known-answer rows reproduce exactly at this commit:

- 71 KAT rows: 5,120 cases passed, 0 failed, 18,238 not reachable;
- 14 cross-check rows: 1,875 passed, 0 failed;
- 1 pqmax construction-check row: 4 passed.

## 2. Round trips, golden files, inherited rules (`standard_roundtrip.rs`)

| Case | Result |
|---|---|
| Public key, sizes 0, 1, 65,535, 65,536, 65,537, 3×65,536 (196,608), plus 65,493 / 65,494 / 65,495 / 131,030 (stream-boundary sizes: metadata + contents = one chunk exactly, one byte over, two chunks exactly) | all byte-exact; file sizes 1,986 … 198,642 bytes |
| 1 GiB streamed through the file API, below-normal priority | encrypt 4.9 s (207 MiB/s), decrypt 2.9 s (353 MiB/s), SHA-256 equal (measured, includes disk I/O on E:) |
| 2 public keys + 1 passphrase | each recipient opens it; the other keys are refused |
| Password (PBKDF2 at the floor, 600,000) | decrypt 0.32 s |
| Signed (ML-DSA-87 + ECDSA P-384), sizes 0, 65,536, 200,000 | right signer accepted; wrong signer and missing `--signer` refused |
| Secret-key file | write, reload, wrong passphrase refused; never on disk in clear |
| File API | name and mtime restored; `-o <file>` works; no overwrite |
| Golden `public-key.pqx` (72,006 B), `password.pqx` (70,377 B), `signed.pqx` (76,809 B) | byte-exact against `plaintext.bin`; field-by-field header parse matches FORMAT.md §11; key fingerprints match MANIFEST.md |
| Rules | CNSA secret first; malformed ML-KEM key refused on use; ML-DSA empty context; PBKDF2 floor and ceiling (599,999, 67,108,865 and 4,294,967,295 refused before derivation); unknown metadata, trailing bytes and unsafe names refused |

## 3. Tamper suite (`standard_tamper.rs`): every case refused, nothing left on disk

Each case runs `decrypt_file` into a folder of its own. Afterwards, the test checks on disk that the output folder is empty and the input folder holds only the tampered input.

| Group | Cases | Refused as (error class: count) |
|---|---:|---|
| Every single-bit flip of a 2,086-byte public-key file (100-byte content) | 16,688 | by region: magic Malformed 64; version Unsupported 16; profile Malformed 8; flags Malformed 7 + Signature 1; file salt NoKey 256; payload salt HeaderAuth 256; chunk size Malformed 32; stanza count Malformed 16; stanza type Malformed 7 + Unsupported 1; stanza length Malformed 32; ML-KEM ciphertext NoKey 12,544; ECDH ephemeral NoKey 776; wrapped FK NoKey 640; header MAC HeaderAuth 384; chunk 0 Chunk 1,264; file tag FileTag 384. 38.8 s on 4 threads; slowest case 25.9 ms |
| Every bit of the file tag and signature block of a 6,890-byte signed file | 38,808 | FileTag 384, Signature 38,424. 90.9 s |
| Every bit of a password stanza (type, length, salt, iterations, wrapped FK) at the real floor of 600,000 | 968 | type Malformed 7 + Unsupported 1; length Malformed 32; salt NoKey 256; iterations KdfParams 14 + NoKey 18; wrapped FK NoKey 640. 115.2 s on 4 threads |
| Truncation, unsigned 4-chunk file (every chunk boundary, +1, +16, mid-chunk, last byte, header, tag) | 33 | Chunk 19, Truncated 14 |
| Truncation, signed 4-chunk file (as above, plus signature block) | 38 | Chunk 24, Truncated 14 |
| Chunks dropped, duplicated, swapped, reversed, rotated, last replaced, spliced from another file to the same key | 18 | Chunk 18 |
| Headers, stanzas, file tags and signature blocks swapped between files (including a password stanza transplanted between two files with the same passphrase, which only the header MAC can catch) | 11 | Chunk 3, FileTag 1, HeaderAuth 4, NoKey 2, Signature 1 |
| Bytes appended (1, 16, 47, 48, the tag again, the last chunk again, a full chunk; signed and unsigned) | 14 | Chunk 14 |
| Stored iterations 0, 1, 100,000, 599,999, 67,108,865, 2^30, 2^32−1 | 7 | KdfParams 7; each refused in 6.4–17.9 ms including file I/O; every message names stanza 0 and the field |
| Password-stanza limit (`password_stanza_limit`): a crafted file with 5 password stanzas; encrypting to 5 passphrases | 2 | 5-stanza file: KdfParams, `header: 5 password stanzas (max 4)`, refused in 7.8 ms before any derivation (one PBKDF2 run at the floor takes ~0.3 s), nothing on disk. Encrypt: KdfParams, nothing written. A 4-stanza file opens with the 4th stanza's passphrase in 1.58 s (4 PBKDF2 runs at 600,000) |
| Wrong key and wrong passphrase (public-key file with another key or a passphrase; password file with a wrong passphrase or a key; signed file with another signer's key or a key without signature keys; wrong recipient) | 7 | NoKey 5, Signature 2 |
| Ctrl+C during a 1 GiB decrypt (real CTRL_C_EVENT; `cli.rs`) | 1 | pqmax exit 0xC000013A (−1073741510); output folder empty |
| Hard kill (TerminateProcess) during a 1 GiB decrypt (`cli.rs`) | 1 | output folder empty |

**Maximum duration of one password-stanza tamper case: 22.45 s** (measured, with 4 worker threads busy; 22.58 s at `da09347`, 24.54 s in a development run). The case was bit 953, which flips the stored count to 34,154,432, below the ceiling. The ceiling bounds one stanza at about 36–39 s (estimated, `benchmarks.txt`). With at most 4 password stanzas per file, the worst case for a passphrase holder is 4 × that, about 2.4–2.6 min (estimated: the single-stanza figure scaled ×4).

## 4. Wycheproof (C2SP/wycheproof @ `c0cfeee0654850a5f407628a00381e6e685227cd`; 22 files in `tests/vectors/MANIFEST.md`)

Result semantics: valid must be accepted with the expected output, invalid must be refused, and an accepted "acceptable" case must give the expected output. Library: aws-lc-rs 1.20.0 `fips` (AWS-LC 4.3.0), except where noted. **Failures: 0. Gate: no stop.**

| Algorithm | Test | File | Passed | Failed | Not reachable (reason) |
|---|---|---|---:|---:|---|
| **PBKDF2-HMAC-SHA-384** | PbkdfTest (derive and verify) | `pbkdf2_hmacsha384_test.json` | **58** | 0 | 0 |
| **PBKDF2-HMAC-SHA-512** | PbkdfTest (derive and verify) | `pbkdf2_hmacsha512_test.json` | **58** | 0 | 0 |
| AES-256-GCM | seal, 96-bit IV | `aes_gcm_test.json` | 39 | 0 | 250: 211 AES-128/192 (not a pqmax algorithm); 39 IV ≠ 96 bits (the API takes 96-bit nonces; pqmax uses them) |
| AES-256-GCM | open, 96-bit IV (includes modified tags) | `aes_gcm_test.json` | 66 | 0 | 250 (same reasons) |
| HMAC-SHA-384 | MacTest | `hmac_sha384_test.json` | 174 | 0 | 0 |
| HMAC-SHA-512 | MacTest | `hmac_sha512_test.json` | 174 | 0 | 0 |
| HKDF-SHA-384 | HkdfTest | `hkdf_sha384_test.json` | 83 | 0 | 0 |
| HKDF-SHA-512 | HkdfTest | `hkdf_sha512_test.json` | 83 | 0 | 0 |
| ECDH P-384 | EcdhEcpointTest (raw SEC1 points) | `ecdh_secp384r1_ecpoint_test.json` | 790 | 0 | 0 |
| ECDH P-384 | EcdhTest (X.509 DER keys) | `ecdh_secp384r1_test.json` | 0 | 0 | 1,047: pqmax keys hold raw points only |
| ECDH P-521 | EcdhEcpointTest | `ecdh_secp521r1_ecpoint_test.json` | 661 | 0 | 0 |
| ECDH P-521 | EcdhTest (X.509 DER keys) | `ecdh_secp521r1_test.json` | 0 | 0 | 916: as above |
| ECDSA P-384/SHA-384 | P1363 verify (fixed r‖s) | `ecdsa_secp384r1_sha384_p1363_test.json` | 280 | 0 | 0 |
| ECDSA P-384/SHA-384 | DER verify | `ecdsa_secp384r1_sha384_test.json` | 0 | 0 | 504: pqmax uses the fixed encoding |
| ECDSA P-521/SHA-512 | P1363 verify | `ecdsa_secp521r1_sha512_p1363_test.json` | 318 | 0 | 0 |
| ECDSA P-521/SHA-512 | DER verify | `ecdsa_secp521r1_sha512_test.json` | 0 | 0 | 542: as above |
| ML-KEM-1024 | MLKEMTest decapsulation (dk from the vector seed via liboqs `keypair_derand`; ek must match) | `mlkem_1024_test.json` | 182 | 0 | 20: wrong-length seeds (seeded keygen is not exposed by aws-lc-rs) |
| ML-KEM-1024 | MLKEMTest keyGen, seed → ek (**liboqs** 2966c35) | `mlkem_1024_test.json` | 202 | 0 | 0 |
| ML-KEM-1024 | MLKEMEncapsTest encapsulation-key check (new + encapsulate) | `mlkem_1024_encaps_test.json` | 269 | 0 | 0 |
| ML-KEM-1024 | MLKEMEncapsTest deterministic encapsulation | `mlkem_1024_encaps_test.json` | 0 | 0 | 269: deterministic encapsulation is not exposed |
| ML-KEM-1024 | MLKEMKeyGen (seed) | `mlkem_1024_keygen_seed_test.json` | 0 | 0 | 100: seeded keygen is not exposed |
| ML-KEM-1024 | MLKEMDecapsValidationTest (dk checks on use + decapsulation) | `mlkem_1024_semi_expanded_decaps_test.json` | 9 | 0 | 0 |
| ML-DSA-87 | MlDsaVerify, empty context | `mldsa_87_verify_test.json` | 234 | 0 | 7: non-empty context (pqmax uses the empty context) |
| ML-DSA-87 | keyGen from seed (`from_seed` → pk), one case per key group | `mldsa_87_sign_seed_test.json` | 42 | 0 | 0 |
| ML-DSA-87 | expected signatures verified, empty context | `mldsa_87_sign_seed_test.json` | 72 | 0 | 21: 17 internal interface, 4 non-empty context |
| ML-DSA-87 | deterministic signing | `mldsa_87_sign_seed_test.json` | 0 | 0 | 93: signing randomness is not exposed (hedged only) |
| ML-DSA-87 | expected signatures verified (expanded-key file), empty context | `mldsa_87_sign_noseed_test.json` | 52 | 0 | 17: 4 expanded-key checks (pqmax keeps the seed), 10 internal, 3 non-empty context |
| **Total** | 27 rows | | **3,846** | **0** | 4,036 |

**PBKDF2-HMAC-SHA-384/512: 58/58 each against official vectors. The M1 "missing" verdict is closed.** The M1 cross-check (aws-lc-rs vs RustCrypto pbkdf2, 680 + 680) still passes.

## 5. ML-DSA-87 two-way cross-check (not a KAT)

aws-lc-rs 1.20.0 (stable `signature::ML_DSA_87`, keys from a random 32-byte seed through `from_seed`, as pqmax does it) ↔ liboqs 2966c35 (`oqs` feature `ml_dsa`, test crate only). Empty context.

| Direction | Pairs (key, message) | Verified | Bit-flipped signature rejected | Modified message rejected | Failures |
|---|---:|---:|---:|---:|---:|
| aws-lc-rs signs → liboqs verifies (`verify` and `verify_with_ctx_str` with an empty context) | 100 | 100 | 100 | 100 | 0 |
| liboqs signs (`sign` and `sign_with_ctx_str` with an empty context, alternating) → aws-lc-rs verifies | 100 | 100 | 100 | 100 | 0 |

Messages in each direction include the empty message, 1 MiB and 65,537 bytes; the rest are random lengths of 1–4,096 bytes.

## 6. Certified-module check (`certified-module-check.txt`)

| Question | Answer |
|---|---|
| Release that bundles AWS-LC FIPS 3.1.0 | aws-lc-fips-sys **0.13.11** (crates.io; `AWSLC_VERSION_NUMBER_STRING "3.1.0"`) |
| Builds on Windows MSVC with `fips` (aws-lc-rs 1.15.4, scratch target on E:) | **yes**, 72 s (measured); FIPS mode on |
| ML-KEM-1024 exposed | **yes**; keygen/encapsulate/decapsulate round trip ok |
| ML-DSA-87 exposed | **no**: no `NID_MLDSA87` in the 3.1.0 module, and aws-lc-rs compiles ML-DSA only without `fips` |
| All M1 vectors pass again? | cannot: the ML-DSA-87 vectors have nothing to run against |
| Decision | **not adopted; keep AWS-LC FIPS-branch 4.3.0** (DECISIONS OI-2) |

## 7. Clean-clone build (`clean-clone-transcript.txt`)

| Step | Result (measured) |
|---|---|
| Before: fresh `pwsh -NoProfile` | PROCESSOR_ARCHITECTURE, CARGO_TARGET_DIR and LIBCLANG_PATH unset; nasm not on PATH; vendor folder `E:\pqcc-m2b\v` new and empty; target folder absent |
| `git clone` of the workspace repository into `E:\pqcc-m2b\repo` | HEAD `da09347`; no `.cargo/` in the clone |
| `. ./scripts/bootstrap.ps1 -VendorPath E:\pqcc-m2b\v -TargetDir E:\pqcc-m2b\t` | fresh liboqs-rust clone; PR #52 applied and verified (plat_local.h `affe337c…`); environment set; 69 s |
| bootstrap again | "reused (commit IDs and patched hash verified)" (idempotent) |
| `cargo test --release -j 4 -- --test-threads=1` | **exit 0 after 726 s** (full build from nothing + all 91 tests) |
| `git status` in the clone afterwards | clean (0 lines) |

**Repeated at `cd06bee`** (code `01d2b6c`; `clean-clone-transcript-cd06bee.txt`): new folders `E:\pqcc-m2c\{repo,v,t}`, fresh vendor clone with PR #52 verified, bootstrap 70 s, second bootstrap reused the tree, `cargo test --release -j 4 -- --test-threads=1` **exit 0 after 879 s** (all 92 tests), `git status` clean.

Attempt 1 (`E:\pqcc-m2`, `clean-clone-attempt1-transcript.txt`) failed. The new pqmax-kat check matched Cargo.lock with LF-only patterns, while the clone's `core.autocrlf` checkout has CRLF line endings. Commit `da09347` fixed it with line-based parsing, and attempt 2 passed.

The build-time checks were also proven to refuse in their failure cases (exit 101, each with a remedy line):

- wrong vendor path;
- unpatched `plat_local.h`;
- `PROCESSOR_ARCHITECTURE=x86`.

Neither the existing workspace nor the M1 vendored tree (`E:\tools\liboqs-rust-pr52`) was deleted or modified.

## 8. Shipped dependency tree (`cargo-tree.txt`), fmt and clippy (`lint.txt`)

```
pqmax-cli v0.2.0
|-- clap v4.6.10 -> clap_builder (anstyle, clap_lex, terminal_size -> windows-sys), clap_derive (proc-macro)
|-- pqmax-core v0.2.0
|   |-- aws-lc-rs v1.20.0  [features: fips, alloc]
|   |   |-- aws-lc-fips-sys v0.14.5   (build: bindgen, cc, cmake, dunce, regex)
|   |   `-- zeroize v1.9.2
|   |-- subtle v2.6.1
|   `-- zeroize v1.9.2
|-- rpassword v7.5.5 -> rtoolbox, windows-sys
`-- zeroize v1.9.2
```

- Forbidden crates (serde*, network crates, aws-lc-sys): **none found** among the 43 crates of the shipped normal and build tree.
- aws-lc-rs features in the shipped tree: `fips` and `alloc` only; **no `unstable`**.
- `#![forbid(unsafe_code)]` is in both shipped crates, and the word `unsafe` does not occur in their sources.
- `cargo fmt --check -p pqmax-core -p pqmax-cli`: exit 0.
- `cargo clippy --release -p pqmax-core -p pqmax-cli --all-targets -- -D warnings`: exit 0.

## 9. Claim-wording grep

Search over `pqmax/` and `reports/`, case-insensitive, for the two restricted phrases. Every hit must carry the qualifier (AWS-LC FIPS-branch 4.3.0 in FIPS mode; not a CMVP-validated configuration on this PC; ML-DSA-87 is not an approved service).

| Hit | Full wording on the same line? |
|---|---|
| `docs/DECISIONS.md` line 5 (the rule itself) | yes |
| `evidence/m1/build-awslc-fips.log` lines 469, 474, 1039 | no. These lines are the aws-lc-fips-sys package description, which Cargo echoes in the unedited M1 build log; in it, the crate author calls the crate the validated version of AWS-LC. This is third-party text, not a pqmax claim. The raw log is left unedited |

No other file in `pqmax/` or `reports/` contains either phrase. This summary and the report describe the check without repeating the phrases.

## 10. Terminal checklist (`cli-captures.txt`)

| Item | Result |
|---|---|
| `--help` fits 120 columns | passed (longest line 119) |
| `--help`, `encrypt --help`, `decrypt --help` fit 60 columns (COLUMNS=60) | passed (longest 60, 58, 60) |
| No colour when output is redirected | passed (0 ESC bytes in every capture) |
| `NO_COLOR=1` honoured | passed (0 ESC bytes; the code turns colour off whenever NO_COLOR is set) |
| `--no-color` honoured | passed |
| Errors give the operation, the cause and a remedy, on stderr | passed (`pqmax: decrypt failed` / `cause …` / `remedy …`) |
| Exit codes by failure class | passed (0, 2, 3, 4, 5, 6, 7, 8, 9, 10 seen in tests; see FORMAT.md §7) |
| No secrets in output | passed (a tamper-suite assertion checks that the passphrase is absent from every error) |
| Normal and error output fits 60 columns | **failed**: lines up to 212 characters (full paths, the 128-hex fingerprint, the longest cause line at 101). The console wraps them; help text wraps correctly |
| Colour on a real console (red `pqmax: … failed` line) | out of scope: not capturable with redirected output; the code path is a single `IsTerminal` check |
| Hidden passphrase entry (rpassword) | out of scope for automated capture; tests use `--passphrase-file` |

## 11. Benchmarks (`benchmarks.txt`)

- keygen (including calibration): 1.28–1.39 s.
- Calibrated count: 2,017,000–2,057,000 iterations.
- Unlocking a key file at the calibrated count: 1.30 s (target ≥ 1 s).
- Password stanza at the floor: 0.32 s.
- 1 GiB: encrypt 187 MiB/s, decrypt 319 MiB/s.
