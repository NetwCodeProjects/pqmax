# Benchmarks (SPEC §9.7, R29)

**Owner decision (msg 288, relayed in msg 290):** "reuse the measured figures already in evidence/m2 and evidence/m3, each labelled with its commit. Measure only Max key generation (3 runs, below-normal priority) and any SPEC item that has no figure." This replaces the plan's n ≥ 5 runs for every benchmark.

**Machine:** Windows 11 Pro 10.0.26300, x86-64, 16 logical CPUs, 16 GB RAM, data on E:; rustc 1.100.1, release build, static C runtime. Every figure below is **measured** on this PC unless labelled **estimated**. Each figure ran alone: no fuzzing, flip part or other benchmark ran at the same time, and each Argon2id derivation ran on its own.

| SPEC §9.7 item | Profile | Result | n | Commit | Source |
|---|---|---|---:|---|---|
| Encrypt 1 GiB (file to file) | Standard | 4.9 s (211 MiB/s) | 1 | F2 `fb1ba29` | `test-results.txt` part A, `RT \| 1 GiB streamed` |
| | | 4.9 s (207 MiB/s); 4.7 s (218 MiB/s); 5.5 s (187 MiB/s) | 1 each | `cd06bee` (M2); `bf3f5d7` (M3); `da09347` (M2) | `evidence/m2/summary.md`; `evidence/m3/test-results.txt`; `evidence/m2/benchmarks.txt` |
| Decrypt 1 GiB (file to file) | Standard | 3.1 s (331 MiB/s) | 1 | F2 `fb1ba29` | part A |
| | | 2.9 s (353 MiB/s); 3.0 s (340 MiB/s); 3.2 s (319 MiB/s) | 1 each | `cd06bee`; `bf3f5d7`; `da09347` | as above |
| Encrypt 1 GiB (file to file) | Max | 16.4 s (62 MiB/s) | 1 | F2 `fb1ba29` | part A, `MAX \| 1 GiB` |
| | | 16.1 s (64 MiB/s) | 1 | `bf3f5d7` (M3) | `evidence/m3/test-results.txt` |
| Decrypt 1 GiB (file to file) | Max | 17.3 s (59 MiB/s) | 1 | F2 `fb1ba29` | part A |
| | | 16.9 s (60 MiB/s) | 1 | `bf3f5d7` | `evidence/m3/test-results.txt` |
| Key generation | Standard | CLI `keygen --profile standard`, including PBKDF2 calibration and writing the encrypted key file: 1.39, 1.36, 1.28 s; `--sign` 1.30 s | 4 | `da09347` (M2) | `evidence/m2/benchmarks.txt` |
| | | Key pair only, in memory (`SecretBundle::generate`, with signing keys): 0.067, 0.003, 0.003 s (median 0.003 s; the first run includes one-time start-up) | 3 | F2 `fb1ba29` | this file, below |
| **Key generation (new)** | **Max** | Key pair only, in memory (`MaxSecret::generate`, with signing keys): **12.13, 67.75, 12.46 s; median 12.46 s, min 12.13 s, max 67.75 s** | 3 | F2 `fb1ba29` | this file, below |
| Unlock (password stanza) | Standard | Unlock a key file at the calibrated count (≈ 2.05 million iterations, PBKDF2-HMAC-SHA-384), then decrypt a 2-byte file: 1.30 s (target ≥ 1 s, SPEC §3). One stanza at the 600,000 floor: 0.32 s | 1 each | `da09347` (M2) | `evidence/m2/benchmarks.txt` |
| Unlock (password stanza) | Max | One derivation at the floor (Argon2id 2 GiB, t = 4, p = 4 → PBKDF2-HMAC-SHA-512 600,000 → key file → KDF): 6.38 s, peak working set 2,054 MiB | 1 | F2 `fb1ba29` | part A, `argon2id_floor_derivation_alone` |
| | | Same: 6.07 s (M3); 6.91 s (M3 development run) | 1 each | `bf3f5d7`; M3 | `evidence/m3/test-results.txt`; DECISIONS.md A15 |
| | | Encrypt + decrypt to passphrase + key file: 6.2 s + 5.9 s | 1 | F2 `fb1ba29` | part A, `password_with_key_file` |

**Max key generation, measured at F2.**
- Command: `scratch/m4/bench-run.ps1 3 keygen`, that is `cargo bench -j 4 -p pqmax-core --bench pqmax_bench -- 3 keygen` at below-normal priority, script PID 13244, bench PID 32944. The script refuses any HEAD other than F2.
- Started 2026-12-14T19:10:09-08:00; the whole run, including the build, took 97 s.
- Output lines:

```text
BENCH | keygen Standard (with signing keys) | n=3 | median 0.003 s | min 0.003 s | max 0.067 s | runs [0.07, 0.00, 0.00]
BENCH | keygen Max (with signing keys) | n=3 | median 12.457 s | min 12.127 s | max 67.745 s | runs [12.13, 67.75, 12.46]
```

- Max key generation runs ML-KEM-1024, FrodoKEM-1344, Classic McEliece-8192128, HQC-256, ECDH P-521, ML-DSA-87, SLH-DSA-SHAKE-256s and ECDSA P-521 key generation.
- The 67.75 s run is a measured outlier. The likely cause (an inference, **not measured**) is Classic McEliece key generation, which restarts when a random attempt fails to give a systematic form. Its spread was not characterised further; with n = 3, the median is the representative figure.
- The CLI `keygen --profile max` adds one Argon2id 2 GiB derivation to protect the key file, about 6–7 s more (estimated from the unlock figures above).

**Derived figures (estimated):**
- Standard PBKDF2 rate is about 1.9 million iterations/s (600,000 in 0.32 s), so a stanza at the 2^26 ceiling takes about 36–39 s.
- Max worst case for a hostile 4-stanza file is about 6 min (FORMAT.md §16.3).

**Not run (owner msg 288):** the plan's full n ≥ 5 runs of every item at F2. The harness `crates/pqmax-core/benches/pqmax_bench.rs` (cases `keygen`, `unlock`, `standard-1g`, `max-1g`) can produce them: `cargo bench -j 4 -p pqmax-core --bench pqmax_bench -- 5`.
