# M3 evidence summary (Max profile, M3-close)

`T` = `evidence/m3/test-results.txt`. Every part in it comes from **code commit C = `bf3f5d7`**; the part script refuses any other HEAD. Numbers are **measured** on this PC unless labelled **estimated** or **cited**. Machine: Windows 11 Pro 10.0.26300, x86-64, 16 logical CPUs, 16 GB RAM, rustc 1.100.1, MSVC cl 19.52. The C runtime is static for every component.

**Claim wording:** AWS-LC FIPS-branch 4.3.0 in FIPS mode; not a CMVP-validated configuration on this PC; ML-DSA-87 is not an approved service.

The Max-only algorithms claim no FIPS credit. HQC-256 is an extra key-exchange layer that claims no security credit, with CVE-2025-52473 documented (owner decision, msg 274; `docs/HQC-CVE-REVIEW.md`).

## 1. Runs at C

| Part | What | PID | Result | Wall time |
|---|---|---:|---|---:|
| A | whole workspace except the per-field Max flip parts | script 31092 | **130 passed, 0 failed**; LNK4098 0 | 2,189 s |
| S | per-field flips, small signed Max file (8 threads, in-memory test keys) | test 27120 | **260 of 260 refused**, 0 accepted; peak working set 29 MiB | 101 s (6.8 s of flips) |
| P | per-field flips, small Max public-key file (8 threads, in-memory test key) | test 26380 | **240 of 240 refused**, 0 accepted; peak working set 24 MiB | 174 s (4.8 s of flips) |
| W | per-field flips, small Max password file (1 thread, one Argon2id derivation at a time, run alone) | test 24992 | **360 of 360 refused**, 0 accepted; 82 cases ran the KDF; slowest 24.2 s; peak working set 3,080 MiB | 590 s |
| Z | fmt `--check`, clippy `-D warnings` (pqmax-core, pqmax-cli), shipped tree, unsafe check | — | fmt exit 0; clippy exit 0; 79 shipped crates, no serde or network crate; `unsafe: none` | — |

All parts ran at below-normal priority with cargo `-j 4` and `--test-threads=1`. In S and P, `flip_bits_pub` uses 8 threads (owner, msg 277); the keys are generated in memory before the threads start, so no Argon2id runs there (A18). Every refused case was checked on disk for no output file and no `.pqmax-tmp-*` file. W's peak of 3,080 MiB comes from a flipped memory field (m ≈ 3 GiB, within the 4 GiB ceiling).

Superseded runs are kept, not deleted:
- `superseded-8599e5f/`: part A at 8599e5f;
- `superseded-0afd0a6/`: part A and part Z at 0afd0a6.

S1 at 0afd0a6 never recorded a result: two session teardowns stopped it, one of them the Windows Update restart reported in msg 276.

## 2. Per-field flip plan (owner via the Conductor, 2026-12-14; replaces the msg 280 regions)

The rule: every bit of each numeric, length, count, type, version, flag and factor field; in every other field, 1 bit in its first byte, 1 in its last byte, and 2 at positions from the fixed seed **`0x50514D4158334346`** ("PQMAX3CF", SplitMix64; each file's map starts from the seed). **The Max run is per-field, not exhaustive.**
- The field maps come from FORMAT.md §13–§15.
- `field_map_tiles_every_file` (part A) proves each map tiles its file with no gap or overlap and gives each field its required flips.
- `T` lists every flipped bit position (`FLIP-PLAN` lines) and the result per field (`TAMPER-MAX` lines).

| Field (bytes in the 38,601-byte public-key file) | Kind | P flips | S flips | Refused as |
|---|---|---:|---:|---|
| magic 0..8 | every bit | 64 | 64 | Malformed |
| version 8..10 | every bit | 16 | 16 | Unsupported |
| profile 10..11 | every bit | 8 | 8 | Malformed |
| flags 11..12 | every bit | 8 | 8 | Malformed 7, Signature 1 |
| file salt 12..44 | 4 | 4 | 4 | NoKey |
| payload salt 44..76 | 4 | 4 | 4 | HeaderAuth |
| file nonce 76..92 | 4 | 4 | 4 | HeaderAuth |
| chunk size 92..96 | every bit | 32 | 32 | Malformed |
| stanza count 96..98 | every bit | 16 | 16 | Malformed |
| stanza type 98..99 | every bit | 8 | 8 | Malformed |
| stanza length 99..103 | every bit | 32 | 32 | Malformed |
| ML-KEM-1024 ciphertext 103..1671 | 4 | 4 | 4 | NoKey |
| FrodoKEM-1344 ciphertext 1671..23367 | 4 | 4 | 4 | NoKey |
| Classic McEliece ciphertext 23367..23575 | 4 | 4 | 4 | NoKey |
| HQC-256 ciphertext 23575..37996 | 4 | 4 | 4 | NoKey |
| ECDH P-521 ephemeral point 37996..38129 | 4 | 4 | 4 | NoKey |
| XChaCha20-Poly1305 nonce 38129..38153 | 4 | 4 | 4 | NoKey |
| wrapped file key 38153..38249 | 4 | 4 | 4 | NoKey |
| header HMAC-SHA-512 38249..38313 | 4 | 4 | 4 | HeaderAuth |
| header KMAC256 38313..38377 | 4 | 4 | 4 | HeaderAuth |
| chunk 0 38377..38537 | 4 | 4 | 4 | Chunk |
| file tag (KMAC256) 38537..38601 | 4 | 4 | 4 | FileTag |
| signature block (signed file 38601..73232): sealed fingerprint, ML-DSA-87, SLH-DSA-SHAKE-256s and ECDSA P-521 signatures, AES-GCM tag | 4 each | — | 20 | Signature |
| **Total** | | **240** | **260** | |

The W file is 624 bytes: header 98 + password stanza 5 + 169 + MACs 128, then one chunk (160) and the file tag (64).

| Field | Kind | W flips |
|---|---|---:|
| magic, version, profile, flags, chunk size, stanza count, stanza type, stanza length | every bit | 64 + 16 + 8 + 8 + 32 + 16 + 8 + 32 = 184 |
| file salt, payload salt, file nonce | 4 each | 12 |
| stanza salt | 4 | 4 |
| Argon2id memory, passes, lanes; PBKDF2 iterations | every bit | 4 × 32 = 128 |
| factors | every bit | 8 |
| XChaCha20-Poly1305 nonce, wrapped file key | 4 each | 8 |
| header HMAC, header KMAC, chunk 0, file tag | 4 each | 16 |
| **Total** | | **360** |

Per-field result classes for W are in `T` (`TAMPER-MAX | Max password file, per-field flips`). Plan total over the three files: **860 flips**. The Standard file's M2 exhaustive run stands unchanged.

## 3. Passphrases (SPEC §3; A17)

From part A, `passphrase.rs`, 7 tests:
- **Wordlist:** the embedded file is the pinned one (SHA-256 `addd3553…903e`, 108,800 bytes, 7,776 lines 11111..66666 in dice order, 7,776 distinct words).
- **Sampling:** over all 65,536 draws, every index is accepted exactly 8 times (no modulo bias). On 777,600 generated words, chi-square was 7,727 for 7,775 degrees of freedom (accept 7,027..8,523), with every word seen. Max (two-source mix): 64,000 words covered 7,773 of 7,776.
- **CLI refusals, each exit 4 or 10 with stdout empty and nothing written:**
  - Max typed input without `--keyfile`, including 10 EFF words, at encrypt and at keygen;
  - Max without a key file, or `--generate`, with redirected stdout;
  - a typed passphrase under 20 characters.
- **Accepted:** a Max typed passphrase of 20+ characters with `--keyfile` round-trips.
- **Generated passphrase alone:** Max (10 words, no key file, factors `0x00`) and Standard (8 words) 100,000-byte round trips. The passphrases appear in none of the written files.
- **Not tested:** the interactive "shown once on the terminal" path needs a real console and was not captured.

## 4. Golden files (`tests/golden/max/MANIFEST.md`)

- `golden_max_files_decrypt_byte_exactly` decrypts `public-key.pqx`, `signed.pqx` (all three signatures verified), `password-keyfile.pqx` and `password-generated.pqx` byte-exactly.
- `golden_max_layout_matches_format_md` checks `public-key.pqx` (110,153 bytes = header 38,377 + Padmé stream 71,680 + 2 tags + file tag 64), `signed.pqx` (+34,631) and both password stanzas against FORMAT.md.
- The committed set is 3.3 MB, mostly `recipient.pub` (1,391,083 bytes) and `recipient.key` (1,475,392 bytes).

## 5. OI-7, the FIPS-DLL boundary, WS2_32, DLL loading

- **Static C runtime:**
  - pqmax.exe imports no C runtime DLL and no liboqs DLL;
  - the FIPS DLL imports only WS2_32 and KERNEL32;
  - the liboqs boundary test (FrodoKEM, McEliece, HQC, SLH-DSA, both directions) passes.
- **pqmax.exe ↔ FIPS DLL:** `fips_dll_buffers_are_allocated_and_freed_on_the_same_side` passes: 200 rounds of AES-256-GCM, ML-KEM-1024, ML-DSA-87 and ECDSA P-521. The reasoning cites aws-lc-rs `src/ptr.rs` and `src/cbb.rs` (`fips-dll-boundary-and-ws2_32.txt` §0).
- **WS2_32 (`fips-dll-boundary-and-ws2_32.txt`):**
  - Winsock is referenced only by AWS-LC's `bio/socket.c`, `connect.c`, `dgram.c` and `socket_helper.c`.
  - No other object references their functions.
  - pqmax.exe imports 110 DLL functions: none of theirs and no `BIO_*` function.
- **DLL loading:** with a decoy DLL first on PATH and in the current folder, the packaged exe still loads its own DLL; the control runs fail with 0xC000012F and 0xC0000139.
- **Limitation:** a developer build run without the DLL beside it searches PATH.

## 6. Other measurements (part A)

- One Max derivation at the floor: 6.07 s, peak working set 2,054 MiB (test process PID 6732, run alone).
- Max 1 GiB: encrypt 16.1 s (64 MiB/s), decrypt 16.9 s (60 MiB/s).
- KAT gate on this build: 113 result rows, 10,845 cases passed, 0 failed (Wycheproof 3,846 passed / 4,036 not reachable, as in M2).

## 7. Clean clone of C

Passed (`evidence/m3/clean-clone-transcript.txt`):
- `git clone` into the new folder `E:\pqcc-m3close\repo`, then checkout of C (`bf3f5d7`);
- `scripts/bootstrap.ps1` with new empty vendor and target folders: liboqs-rust and liboqs cloned, PR #52 applied and verified, 81 s; a second run reused the tree (idempotent);
- `cargo test --release -j 4 --workspace -- --test-threads=1` (the default test set, including the per-field parts) at below-normal priority: **exit 0 after 3,775 s, 133 passed, 0 failed**;
- `git status` in the clone afterwards: 0 lines (clean).

## 8. Remaining limits

- **M4 items:** fuzzing, `cargo deny`, the full benchmarks, the 60-column output pass, README, THREAT_MODEL (which must carry the HQC risk, msg 274), the final report and the upstream HQC recheck.
- **DLL search path:** a developer build run without its DLL beside it searches PATH.
- **Power loss** during a decrypt can leave a `.pqmax-tmp-*` file (FORMAT.md §8).
- **YubiKey:** test double only, untested on hardware.
