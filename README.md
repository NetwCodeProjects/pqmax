<p align="center"><img src="docs/assets/Post-Quantum%20Encryption%20Editorial%20Banner.png" width="100%" alt="pqmax: post-quantum file encryption tool"></p>

# pqmax

Post-quantum file encryption for Windows: one file format, two profiles.

![Rust 1.100](https://img.shields.io/badge/Rust-1.100-orange) ![Windows x86-64 MSVC](https://img.shields.io/badge/platform-Windows%20x86--64%20MSVC-blue) ![AWS-LC FIPS 4.3.0](https://img.shields.io/badge/AWS--LC%20FIPS-4.3.0-lightgrey) ![liboqs 2966c35 + PR 52](https://img.shields.io/badge/liboqs-2966c35%20%2B%20PR%2052-lightgrey) ![licence not chosen](https://img.shields.io/badge/licence-not%20chosen-lightgrey)

### How your file is encrypted (Max mode)

Each file gets its own random key. Every byte goes through three quantum-resistant ciphers in a row (XChaCha20, Serpent-256, AES-256-GCM). Change one bit and the file is refused.

### How that key is protected

The file key is locked with five key exchanges at once: four post-quantum (ML-KEM-1024, FrodoKEM, Classic McEliece, HQC) and one classic (elliptic-curve P-521). An attacker has to break all five. Or it's locked with your password, where every guess costs 2 GiB of memory.

### How was it tested?

134 tests, 10,845 known-answer cases from official test vectors, and 440 million fuzzing runs with 0 crashes (measured).

<details>
<summary><b>Why four post-quantum algorithms?</b></summary>

They rest on different math. ML-KEM-1024 is NIST's post-quantum standard. FrodoKEM and Classic McEliece use plain lattices and error-correcting codes, and HQC is an extra layer. A break in one family of math does not open the file.

</details>

<details>
<summary><b>Can a file stolen today be opened later?</b></summary>

That is what the post-quantum key exchanges are for. A file stolen today cannot be stored and opened years later, when large quantum computers exist.

</details>

<details>
<summary><b>How do I know who sent it?</b></summary>

Sign it. A signed file carries two signatures (ML-DSA-87 and ECDSA). Max adds a third, SLH-DSA, which relies only on hash functions. Every signature must check out, or the file is refused.

</details>

<details>
<summary><b>How hard is my password to guess? (Max mode)</b></summary>

Your password goes through Argon2id with 2 GiB of memory, then PBKDF2-HMAC-SHA-512. Every guess costs about 6 to 7 seconds and 2 GiB of memory on our test PC (measured). An optional key file adds a second factor.

</details>

<details>
<summary><b>Can someone tell how big my file is? (Max mode)</b></summary>

Only roughly. Padmé padding rounds each file up (by at most 12 %), so its exact size does not show. Standard mode shows the size.

</details>

<details>
<summary><b>What doesn't it protect against?</b></summary>

A computer that is already compromised, for example by malware or a keylogger. See [Not protected against](#not-protected-against).

</details>

---

Standard mode is lighter: one cipher (AES-256-GCM) and two key exchanges (ML-KEM-1024 and P-384). The table lists both modes in full.

| Profile | Algorithms |
|---|---|
| Standard | ML-KEM-1024 + ECDH P-384, HKDF-SHA-384, AES-256-GCM, HMAC-SHA-384; signatures ML-DSA-87 + ECDSA P-384; passphrases PBKDF2-HMAC-SHA-384 |
| Max | Standard's family plus FrodoKEM-1344-SHAKE, Classic McEliece-8192128 and HQC-256 (ECDH P-521); HKDF-SHA-512 XOR KMAC256; XChaCha20 → Serpent-256-CTR → AES-256-GCM; HMAC-SHA-512 + KMAC256; signatures ML-DSA-87 + SLH-DSA-SHAKE-256s + ECDSA P-521; passphrases Argon2id (2 GiB) → PBKDF2-HMAC-SHA-512, optional key file; Padmé size padding |

Cryptographic module: AWS-LC FIPS-branch 4.3.0 in FIPS mode; not a CMVP-validated configuration on this PC; ML-DSA-87 is not an approved service.

The Max-only algorithms claim no FIPS credit. HQC-256 is an extra layer that claims no security credit: CVE-2025-52473 is not fixed upstream ([THREAT_MODEL.md](THREAT_MODEL.md)). Extra algorithms protect against the break of one family; they do not raise the security level above NIST category 5.

## Build

Requirements: Windows 11 x86-64 and the build tools under [Dependencies](#dependencies).

```powershell
. .\scripts\bootstrap.ps1                       # vendors liboqs + PR #52, writes .cargo/config.toml
cargo build --release -j 4 -p pqmax-cli
cargo test --release -j 4 --workspace -- --test-threads=1
.\scripts\package.ps1                            # dist\: pqmax.exe + its FIPS DLL + SHA-256 sums
```

`bootstrap.ps1` needs network access once, to GitHub, to clone liboqs-rust 7f4f8a7 and liboqs 2966c35. It checks every commit ID and patch hash, refuses any other existing tree, and never deletes. `--test-threads=1` keeps the 2 GiB Argon2id tests from running at the same time.

The repository is about 209 MB (measured, tracked files), of which 194 MB are official test vectors (`tests/vectors/MANIFEST.md`).

<details>
<summary><b>External build paths</b></summary>

Outside the repository, all on E:; `bootstrap.ps1` parameters and defaults:

```text
-VendorPath   E:\tools\liboqs-rust-pr52     liboqs-rust 7f4f8a7 + liboqs 2966c35 + PR #52
-TargetDir    E:\tools\pqmax-target-mt      cargo target dir (static CRT); short paths avoid MAX_PATH
-CargoHome    E:\tools\cargo-home           CARGO_HOME: crates and the RustSec advisory-db
-NasmDir      E:\tools\nasm\nasm-3.02
-LibclangDir  E:\tools\llvm\clang+llvm-23.1.7-x86_64-pc-windows-msvc\bin
```

`bootstrap.ps1` writes `.cargo/config.toml` for the machine; git ignores it. Fuzzing also uses `E:\tools\rustup-nightly` (nightly toolchain) and `E:\tools\pqmax-fuzz*` (corpora, build).

</details>

## Usage

```text
Key pair:    pqmax keygen --profile standard|max [--sign] [-o <base>] [--keyfile <F>] [--generate]
Passphrase:  pqmax passphrase [--profile standard|max] [--words N]
Encrypt:     pqmax encrypt -r <pub> [-r <pub>…] [--password [--generate]] [--keyfile <F>] [--sign <key>] <in> -o <out>
Decrypt:     pqmax decrypt -i <key> | --password  [--keyfile <F>] [--signer <pub>] <in> [-o <dir|file>]
Inspect:     pqmax inspect [--json] <file>
Fingerprint: pqmax fingerprint <pub>
Help:        pqmax --help | pqmax <command> --help
```

<details>
<summary><b>Options, rules and exit codes</b></summary>

- `keygen` writes `<base>.pub` and `<base>.key`. The secret key is always encrypted to a passphrase (Standard: 20+ characters or 8 generated words; Max: 10 generated words, or a typed 20+ character passphrase together with `--keyfile`).
- The profile follows the recipients' keys. Mixing profiles is refused. A passphrase-only file is Standard unless `--profile max` is given.
- `decrypt` restores the stored file name in the output folder (default: the current folder) unless `-o` names a file. It never overwrites, and it writes nothing unless every check passes.
- A signed file needs `--signer <pub>`, and every signature must verify.
- Passphrases are read from the console without echo. `--passphrase-file <F>` reads one from a file (automation). Never put a passphrase on the command line.
- Generated passphrases are shown once on the interactive terminal. With redirected output pqmax refuses to generate one.
- `--yubikey` is refused: the YubiKey factor exists only as a test double and is **untested on hardware**.
- `--no-color` or `NO_COLOR` turns colour off. Output wraps at 60 columns, except fingerprints, long paths, passphrases and `--json`.

Exit codes:

```text
0 ok          2 usage        3 I/O           4 malformed / refused
5 KDF limits  6 wrong key    7 integrity     8 signature
9 output exists              10 passphrase   11 crypto library
```

Every error prints `pqmax: <operation> failed`, a `cause` and a `remedy` on stderr. No message contains a key, a passphrase or plaintext.

</details>

## Deployment

`pqmax.exe` needs the FIPS module `aws_lc_fips_0_14_5_crypto.dll` beside it. `scripts\package.ps1` puts the two together with SHA-256 sums, and from that folder Windows loads the DLL beside the exe even if a decoy is on PATH (tested). A developer build run from `target\release` without the DLL beside it searches PATH. pqmax makes no network access.

## Not protected against

Out of scope (SPEC §2, word for word): a compromised PC (malware, keyloggers), memory forensics while the tool is running, coercion, deniability (hiding that a file is encrypted), and local timing side channels beyond what the libraries already defend.

Assets, adversaries and the remaining risks: [THREAT_MODEL.md](THREAT_MODEL.md).

## Dependencies

Two cryptographic libraries do the heavy lifting: AWS-LC FIPS 4.3.0 (through aws-lc-rs) and liboqs 2966c35 with PR #52 (through oqs). `cargo deny check` is clean.

<details>
<summary><b>All 18 direct crates, data and build tools</b></summary>

Direct crates, at their `Cargo.lock` versions. All come from crates.io except `oqs`, which resolves to the vendored path tree.

| Crate | Version | Used by | Purpose |
|---|---|---|---|
| aws-lc-rs (`fips`, `alloc`) | 1.20.0 | core, kat | AWS-LC FIPS-branch 4.3.0 (aws-lc-fips-sys 0.14.5): ML-KEM-1024, ML-DSA-87, AES-256-GCM, HKDF, HMAC, PBKDF2, SHA-2/3, ECDH, ECDSA, RNG |
| oqs | 0.11.0 | core, kat (dev) | liboqs 2966c35 (0.16.0 + 11) via liboqs-rust 7f4f8a7, patched with slhdsa-c PR #52: FrodoKEM-1344-SHAKE, Classic McEliece-8192128, HQC-256, SLH-DSA-SHAKE-256s |
| serpent | 0.6.0 | core, kat (dev) | Serpent-256 |
| ctr | 0.10.1 | core, kat (dev) | CTR mode around Serpent |
| chacha20 | 0.10.2 | core, kat (dev) | XChaCha20 |
| chacha20poly1305 | 0.11.0 | core, kat (dev) | XChaCha20-Poly1305 key wrap |
| argon2 | 0.6.0 | core, kat (dev) | Argon2id |
| tiny-keccak (`kmac`) | 2.0.2 | core, kat (dev) | KMAC256 |
| getrandom | 0.4.4 | core | OS randomness (`ProcessPrng`) |
| zeroize | 1.9.2 | core, cli | wiping secrets |
| subtle | 2.6.1 | core | constant-time comparison |
| sha2 | 0.11.3 | core (build), kat (build, dev) | build-script hash checks; test cross-checks |
| clap | 4.6.10 | cli | command line |
| rpassword | 7.5.5 | cli | passphrase prompt without echo |
| serde_json | 1.0.157 | kat | reading ACVP and Wycheproof JSON (tests only) |
| ml-kem | 0.3.8 | kat (dev) | ML-KEM cross-implementation check (tests only) |
| pbkdf2 | 0.13.0 | kat (dev) | PBKDF2 cross-check (tests only) |
| libfuzzer-sys | 0.4.13 | fuzz (separate workspace) | cargo-fuzz harness (never shipped) |

**Data:** the EFF Large Wordlist, embedded unchanged (SHA-256 `addd3553…903e`, CC BY 3.0 US).

**Audit:** `cargo deny check` is clean for licences, bans, sources and advisories (RustSec advisory-db `e38d1f9`); see `deny.toml`.

Build tools (versions measured on the build PC):

```text
rustc / cargo   1.100.1 stable (MSVC); nightly 1.102.0 (a27f10be2) for fuzzing only
MSVC            cl 19.52.37032 (Visual Studio 2026, toolset 14.52)
CMake 4.4.4     Ninja 1.13.2     Go 1.27.4     NASM 3.02     LLVM/libclang 23.1.7
Perl 5.44.0 (Git for Windows)    Git 2.56.1    PowerShell 7.7.1
cargo-fuzz 0.13.2                cargo-deny 0.22.3
```

</details>

## Documentation

[FORMAT.md](FORMAT.md) (byte format v1) · [THREAT_MODEL.md](THREAT_MODEL.md) · [SPEC.md](SPEC.md) · [docs/DECISIONS.md](docs/DECISIONS.md) · [docs/HQC-CVE-REVIEW.md](docs/HQC-CVE-REVIEW.md) · evidence: `evidence/m1`–`m4`

## Credits and licence

Generated passphrases use the EFF Large Wordlist by the Electronic Frontier Foundation (https://www.eff.org/dice), licensed CC BY 3.0 US. It is embedded unchanged and pinned by SHA-256.

Licence: not yet chosen. The repository licence is the owner's decision.

Publishing is the owner's decision; export-control review required first.
