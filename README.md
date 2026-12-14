# pqmax

Post-quantum file encryption for Windows: one file format, two profiles.

| Profile | Algorithms |
|---|---|
| Standard | ML-KEM-1024 + ECDH P-384, HKDF-SHA-384, AES-256-GCM, HMAC-SHA-384; signatures ML-DSA-87 + ECDSA P-384; passphrases PBKDF2-HMAC-SHA-384 |
| Max | Standard's family plus FrodoKEM-1344-SHAKE, Classic McEliece-8192128 and HQC-256 (ECDH P-521); HKDF-SHA-512 XOR KMAC256; XChaCha20 → Serpent-256-CTR → AES-256-GCM; HMAC-SHA-512 + KMAC256; signatures ML-DSA-87 + SLH-DSA-SHAKE-256s + ECDSA P-521; passphrases Argon2id (2 GiB) → PBKDF2-HMAC-SHA-512, optional key file; Padmé size padding |

Cryptographic module: AWS-LC FIPS-branch 4.3.0 in FIPS mode; not a CMVP-validated configuration on this PC; ML-DSA-87 is not an approved service.

The Max-only algorithms claim no FIPS credit. HQC-256 is an extra layer that claims no security credit: CVE-2025-52473 is not fixed upstream ([THREAT_MODEL.md](THREAT_MODEL.md)). Extra algorithms protect against the break of one family; they do not raise the security level above NIST category 5.

## Build

Requirements: Windows 11 x86-64, Rust 1.100 (MSVC), Visual Studio 2026 C++, CMake, Go, PowerShell 7, NASM 3.02 at `E:\tools\nasm\nasm-3.02`, LLVM 23.1.7 (libclang) at `E:\tools\llvm\…` (paths: [reports/installs.md](../reports/installs.md); override with `-NasmDir`, `-LibclangDir`).

```powershell
. .\scripts\bootstrap.ps1                       # vendors liboqs + PR #52, writes .cargo/config.toml
cargo build --release -j 4 -p pqmax-cli
cargo test --release -j 4 --workspace -- --test-threads=1
.\scripts\package.ps1                            # dist\: pqmax.exe + its FIPS DLL + SHA-256 sums
```

`bootstrap.ps1` needs network access once, to GitHub, to clone liboqs-rust 7f4f8a7 and liboqs 2966c35. It checks every commit ID and patch hash, refuses any other existing tree, and never deletes. `--test-threads=1` keeps the 2 GiB Argon2id tests from running at the same time.

The repository is about 209 MB (measured, tracked files), of which 194 MB are official test vectors (`tests/vectors/MANIFEST.md`).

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

## Deployment

`pqmax.exe` needs the FIPS module `aws_lc_fips_0_14_5_crypto.dll` beside it. `scripts\package.ps1` puts the two together with SHA-256 sums, and from that folder Windows loads the DLL beside the exe even if a decoy is on PATH (tested). A developer build run from `target\release` without the DLL beside it searches PATH. pqmax makes no network access.

## Not protected against

Out of scope (SPEC §2, word for word): a compromised PC (malware, keyloggers), memory forensics while the tool is running, coercion, deniability (hiding that a file is encrypted), and local timing side channels beyond what the libraries already defend.

Assets, adversaries and the remaining risks: [THREAT_MODEL.md](THREAT_MODEL.md).

## Documentation

[FORMAT.md](FORMAT.md) (byte format v1) · [THREAT_MODEL.md](THREAT_MODEL.md) · [SPEC.md](SPEC.md) · [docs/DECISIONS.md](docs/DECISIONS.md) · [docs/HQC-CVE-REVIEW.md](docs/HQC-CVE-REVIEW.md) · evidence: `evidence/m1`–`m4`

## Credits and licence

Generated passphrases use the EFF Large Wordlist by the Electronic Frontier Foundation (https://www.eff.org/dice), licensed CC BY 3.0 US. It is embedded unchanged and pinned by SHA-256.

Licence: not yet chosen. The repository licence is the owner's decision.

Publishing is the owner's decision; export-control review required first.
