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

A computer that is already compromised, for example by malware or a keylogger. See [THREAT_MODEL.md](THREAT_MODEL.md#out-of-scope).

</details>

<details>
<summary><b>What is Standard mode?</b></summary>

Standard mode is lighter: one cipher (AES-256-GCM) and two key exchanges (ML-KEM-1024 and P-384). The table lists both modes in full.

| Profile | Algorithms |
|---|---|
| Standard | ML-KEM-1024 + ECDH P-384, HKDF-SHA-384, AES-256-GCM, HMAC-SHA-384; signatures ML-DSA-87 + ECDSA P-384; passphrases PBKDF2-HMAC-SHA-384 |
| Max | Standard's family plus FrodoKEM-1344-SHAKE, Classic McEliece-8192128 and HQC-256 (ECDH P-521); HKDF-SHA-512 XOR KMAC256; XChaCha20 → Serpent-256-CTR → AES-256-GCM; HMAC-SHA-512 + KMAC256; signatures ML-DSA-87 + SLH-DSA-SHAKE-256s + ECDSA P-521; passphrases Argon2id (2 GiB) → PBKDF2-HMAC-SHA-512, optional key file; Padmé size padding |

Cryptographic module: AWS-LC FIPS-branch 4.3.0 in FIPS mode; not a CMVP-validated configuration on this PC; ML-DSA-87 is not an approved service.

The Max-only algorithms claim no FIPS credit. HQC-256 is an extra layer that claims no security credit: CVE-2025-52473 is not fixed upstream ([THREAT_MODEL.md](THREAT_MODEL.md)). Extra algorithms protect against the break of one family; they do not raise the security level above NIST category 5.

</details>

## Usage

Download `pqmax-…-windows-x86_64.zip` from [Releases](https://github.com/NetwCodeProjects/pqmax/releases) and unzip it. Keep `pqmax.exe` and its DLL together.

<details>
<summary><b>Walkthrough: make keys, encrypt, decrypt</b></summary>

Open PowerShell in that folder. Here `report.pdf` stands for any file of yours.

**1. Make your keys.** Press Enter twice to take the defaults (Max, no signing key).

```powershell
.\pqmax.exe keygen
```

```text
Profile: max or standard? [max]
Add a signing key? [y/N]
```

pqmax shows a 10-word passphrase once. Write it down: it unlocks your secret key. You now have `pqmax.pub` (share it) and `pqmax.key` (keep it).

**2. Encrypt a file** to a public key: `-r <public key> <file>`.

```powershell
.\pqmax.exe encrypt -r .\pqmax.pub .\report.pdf
```

This writes `redacted.pqx`. The name never shows what is inside, and nothing is overwritten: the next file is `redacted-2.pqx`.

**3. Decrypt it** with the secret key: `-i <key file> <encrypted file>`. pqmax asks for the passphrase.

```powershell
.\pqmax.exe decrypt -i .\pqmax.key .\redacted.pqx -o .\report-restored.pdf
```

Without `-o`, pqmax restores the original name (`report.pdf`) in the current folder, and refuses if that file is already there.

All commands and options: [docs/USAGE.md](docs/USAGE.md), or `.\pqmax.exe <command> --help`.

</details>

## Documents

<details>
<summary><b>All documents</b></summary>

| Document | What it covers |
|---|---|
| [SPEC.md](SPEC.md) | What pqmax must do, and why |
| [docs/USAGE.md](docs/USAGE.md) | Every command, option, rule and exit code |
| [docs/BUILD.md](docs/BUILD.md) | Building from source, build paths, dependencies and build tools |
| [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) | Installing the release files; what pqmax does not protect against |
| [FORMAT.md](FORMAT.md) | The `.pqx` byte format (version 1) |
| [THREAT_MODEL.md](THREAT_MODEL.md) | Assets, adversaries and remaining risks |
| [docs/DECISIONS.md](docs/DECISIONS.md) | Design decisions and their reasons |
| [docs/HQC-CVE-REVIEW.md](docs/HQC-CVE-REVIEW.md) | The HQC-256 CVE review |

Test evidence: `evidence/m1` to `evidence/m4`.

</details>

## Credits and licence

Generated passphrases use the EFF Large Wordlist by the Electronic Frontier Foundation (https://www.eff.org/dice), licensed CC BY 3.0 US. It is embedded unchanged and pinned by SHA-256.

Licence: not yet chosen.
