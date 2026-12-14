# M3 evidence summary (Max profile; HQC gate open)

`T` = `evidence/m3/test-results.txt` (every test, run in parts from one commit). Numbers are **measured** on this PC unless labelled **estimated** or **cited**. Machine: Windows 11 Pro 10.0.26300, x86-64, 16 logical CPUs, 16 GB RAM. Static C runtime for every component.

**Claim wording:** AWS-LC FIPS-branch 4.3.0 in FIPS mode; not a CMVP-validated configuration on this PC; ML-DSA-87 is not an approved service. The Max-only algorithms claim no FIPS credit. **Max is not ready to ship: the HQC CVE gate is open** (`docs/HQC-CVE-REVIEW.md`). No Max golden file exists (`tests/golden/max/MANIFEST.md`).

## 1. Runs

All evidence comes from code commit `0afd0a6`, run in parts (DECISIONS M3, "Evidence run in parts"):

| Part | Content | Result |
|---|---|---|
| A | the whole workspace except the exhaustive Max flip parts and the signature-block halves | **120 passed, 0 failed**; 2,385 s; LNK4098 0 |
| Z | fmt, clippy `-D warnings`, shipped tree, unsafe check | fmt exit 0, clippy exit 0, no forbidden crate among 79, `unsafe: none` |
| S1–S2 (signature-block flips, bounded set) | | **not run to completion**: S1 was started twice and stopped both times by a session teardown before it finished; no result recorded |
| P01–P12 (exhaustive Max public-key file flips) | | **not run** |
| W1–W3 (exhaustive Max password-stanza flips) | | **not run** |

The earlier part A at `8599e5f` (also 120 passed, 0 failed, 2,144 s) is kept in `superseded-8599e5f/`.

**Gap:** about 12 h of exhaustive flip runs remain (estimated: about 0.3 s CPU per public-key case × 308,008 cases on 4 threads, about 6.8 h; password stanza about 2.5 h; signature block about 1.5 h). One background run is limited to 2 h, and the agent sessions ended twice during S1, stopping the run each time. The tests exist, compile and pass clippy; their byte ranges are checked by `exhaustive_parts_cover_every_bit` (passed in part A). The case set was not reduced.

## 2. HQC CVE gate

- CVE-2025-52473: **not confirmed fixed**. CVE-2025-48946: mechanism absent by code comparison, with no upstream statement.
- Gate **not cleared**. The blocker went to the Director, and the owner's decision is pending (option 3 recommended).
- Interim plan followed: no Max golden file, no ship claim, nothing shipped with HQC, no `-O0` patch.

## 3. OI-7: one C runtime, boundary test, KAT rerun

- One static C runtime. Part A ran `runtime_boundary.rs`, and every check passed:
  - FrodoKEM-1344-SHAKE 20 rounds, Classic McEliece-8192128 4, HQC-256 20, SLH-DSA-SHAKE-256s 3; buffers both ways;
  - pqmax.exe imports bcryptprimitives, kernel32, aws_lc_fips_0_14_5_crypto.dll, ntdll, api-ms-win-core-synch, bcrypt: no C runtime DLL and no liboqs DLL;
  - the FIPS DLL imports WS2_32 and KERNEL32 only.
- LNK4098: 0 lines in part A.
- KAT gate on this build:
  - `kat-gate-crt-static.txt` at 7cb1020: 60 tests passed, 0 failed;
  - part A at `0afd0a6`: the same 60 tests and 113 result rows, 10,845 cases passed and 0 failed; Wycheproof 3,846 / 0 / 4,036 not reachable, identical to M2.

## 4. DLL loading

`decoy_aws_lc_dll_on_path_or_in_current_folder_is_not_loaded` (part A):
- packaged folder, no decoy: exit 0;
- control, exe without its DLL: a non-PE decoy gives 0xC000012F, and a renamed version.dll gives 0xC0000139. The decoys are effective;
- packaged exe with either decoy first on PATH and in the current folder: exit 0, so its own DLL was loaded.

Limitation: an exe run without its DLL beside it searches PATH (DECISIONS M3).

## 5. A15: Max password derivation, measured, and the exhaustive-run estimate

| Item | Value |
|---|---|
| One derivation at the floor (Argon2id 2,097,152 KiB, t=4, p=4 → PBKDF2-HMAC-SHA-512 600,000 → key file → HKDF-SHA-512 XOR KMAC256), run alone at below-normal priority | **6.91 s**, peak working set **2,054 MiB** (measured; test process PID 9748; `argon2id_floor_derivation_alone`) |
| Same test in the evidence run | 7.06 s, peak working set 2,055 MiB (measured; part A, test process PID 32820, `--test-threads=1`, below-normal priority) |
| Cases in the exhaustive password-stanza run that run the KDF | about 1,260 of 1,392 (estimated from the layout: salt 256, nonce 192, wrapped key 768, in-range parameter flips about 45) |
| Estimated total | about 2.5 h (1,260 × 6.9 s, plus extra for in-range larger m, t and iterations), **under 12 h**, so no Director approval was needed. It was planned serialized at below-normal priority in 3 parts (each under 2 h), but **not run** (§1) |
| Measured total | **not measured**: parts W1–W3 were not run (§1) |

## 6. Round trips (Max)

Part A, measured:
- sizes 0, 1, 65,535, 65,536, 65,537, 3×65,536: ok;
- 1 GiB: encrypt 17.9 s (57 MiB/s), decrypt 18.2 s (56 MiB/s);
- 3 public keys + passphrase with key file: ok; password open 7.0 s;
- passphrase + key file: encrypt 7.0 s, decrypt 6.8 s;
- passphrase + key file + YubiKey test double: ok;
- signed with a signer key from a Max secret-key file: all three signatures verified;
- Padmé: worst overhead 5.81 %;
- RNG two-source test, Serpent key-size guard, key bundles: ok.

Password-only Max: not run, blocked by the wordlist decision.

## 7. Tamper suite

Every case listed was refused, and a check on disk after each case found no output file and no temp file (part A).

**Max** (`max_tamper.rs`):

| Group | Cases | Classes |
|---|---:|---|
| Truncation (unsigned / signed) | 36 / 41 | Chunk, Truncated |
| Chunks dropped, duplicated, swapped, reordered, spliced | 18 | Chunk |
| Swaps between files, Max against Standard both ways | 16 | Chunk 3, FileTag 1, HeaderAuth 5, Malformed 4, NoKey 1, Signature 1, Unsupported 1 |
| Appended bytes | 14 | Chunk |
| KDF bounds (m, t, p, iterations), undefined factors, 5 stanzas | 29 | KdfParams / Malformed, each refused in 6.9–17.2 ms incl. I/O |
| Wrong key, passphrase, key file, missing or extra YubiKey response, wrong signer | 13 | NoKey, Signature |
| Padmé: non-zero padding, wrong padded length | 12 | Metadata |
| Re-sealed signature block: each signature alone by another key, one SLH bit, all three | 5 | Signature (verdicts named per algorithm) |
| Secret-key file: decrypt refused; a damaged key refused (in memory, writes nothing) | 2 | Malformed, Chunk |
| Exhaustive public-key file (P01–P12), password stanza (W1–W3), signature-block set (S1–S2) | — | **not run (§1)** |

**Standard** (`standard_tamper.rs`; every refusal line now states the on-disk result):
- exhaustive public-key file: 16,688 flips;
- every bit of the signed file's tag and signature block: 38,808;
- password stanza: 968;
- truncation: 33 / 38;
- chunks: 18;
- swaps: 11;
- appends: 14;
- iterations: 7;
- wrong key or signer: 7;
- 5-stanza file: 1.

All of them were refused.

## 8. CLI (Max)

Part A:
- Max keygen `--sign` with a key file, fingerprint, encrypt `-r --sign`, inspect, and decrypt `-i --signer`: exit 0, content identical.
- Refusals with operation/cause/remedy and nothing written:
  - keygen or `--password` without `--keyfile` (A14): exit 4;
  - `--yubikey`: exit 4;
  - passphrase under 20 characters: exit 10;
  - three profile-mixing cases: exit 4;
  - `passphrase`: exit 4.

## 9. Clean clone

**Not run.** The clean-clone proof (`scratch/m3/clean-clone.ps1`) needs a full build plus the workspace tests, more than one session reliably allows (§1). The M2 clean-clone proof (cd06bee) stands for the bootstrap; the M3 changes to bootstrap (crt-static) were exercised only in this workspace.

## 10. Lint and the shipped tree

Part Z: `cargo fmt --check` exit 0; `cargo clippy --release -p pqmax-core -p pqmax-cli --all-targets -- -D warnings` exit 0; shipped tree of 79 crates, no serde and no network crate; `#![forbid(unsafe_code)]` in both crates; the word `unsafe` appears nowhere in the shipped sources.

## 11. Claim-wording check

Grep over the workspace (excluding research-inbox) for the two restricted phrases finds only DECISIONS.md line 5, which carries the full qualifier, and the aws-lc-fips-sys package description echoed in the unedited M1 build log.

## 12. Departures and incidents

- **Evidence in parts.** One background run is limited to 2 h here, and the whole run is estimated at about 4.5 h. The parts (A, S, P1–P4, W1–W3, Z) run from one commit, and their union is the plan's workspace test set (DECISIONS M3).
- **A first tamper attempt was stopped** by the tool's 2 h background limit during the signature-block flips (no result recorded; I did not stop it). The test and its process tree ended with it. The split into parts is the response to this.
- **RNG:** `getrandom` (`ProcessPrng`) instead of a direct BCryptGenRandom call (no unsafe code).
- **C runtime:** static instead of the plan's preferred `/MD` (DECISIONS OI-7).
- **Approved-file note:** files changed outside the 20 approved outputs (`lib.rs`, `pqmax-core/build.rs`, `pqmax-kat/build.rs`, `scripts/bootstrap.ps1`) and the supporting record `evidence/m3/kat-gate-crt-static.txt` are listed in `reports/M3-report.md` §9.
