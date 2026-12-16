<p align="center"><img src="docs/assets/Post-Quantum%20Encryption%20Editorial%20Banner.png" width="100%" alt="pqmax: post-quantum file encryption tool"></p>

# pqmax

Post-quantum file encryption for Windows: one file format, two profiles.

![Rust 1.100](https://img.shields.io/badge/Rust-1.100-orange) ![Windows x86-64 MSVC](https://img.shields.io/badge/platform-Windows%20x86--64%20MSVC-blue) ![AWS-LC FIPS 4.3.0](https://img.shields.io/badge/AWS--LC%20FIPS-4.3.0-lightgrey) ![liboqs 2966c35 + PR 52](https://img.shields.io/badge/liboqs-2966c35%20%2B%20PR%2052-lightgrey) ![licence not chosen](https://img.shields.io/badge/licence-not%20chosen-lightgrey)

### How your file is encrypted (Max mode)

Each file gets its own random key. Every byte goes through three quantum-resistant ciphers in a row (XChaCha20, Serpent-256, AES-256-GCM). Change one bit and the file is refused.

### How that key is protected

The file key is locked with five key exchanges at once: four post-quantum (ML-KEM-1024, FrodoKEM, Classic McEliece, HQC) and one classic (elliptic-curve P-521). An attacker has to break all five. Or it's locked with your password, where every guess costs 2 GiB of memory.

### How was it tested?

144 tests, 10,845 known-answer cases from official test vectors, and 440 million fuzzing runs with 0 crashes on the RC 1 decrypt code (measured; decrypt changed after RC 3, so a new fuzz run is due before the next release).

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

> [!IMPORTANT]
> **Whose public key?** Encrypt with the public key of the person who will open the file: only their secret key can decrypt it. A file encrypted with your own `pqmax.pub` opens only for you. Share your `pqmax.pub`; never share your `pqmax.key`.

> [!NOTE]
> **Keys are detected automatically:** pqmax looks in the `keys` folder for `.pub` and `.key` files. You can also give a path with `-r`, `-i`, `--sign` or `--signer`. pqmax always prints the path of every key it uses.

<details>
<summary><b>Walkthrough: make keys, encrypt, decrypt</b></summary>
<br>

**1. Make your keys.** Press Enter twice to take the defaults (Max, no signing key).

pqmax shows a 10-word passphrase once, in green on one line. Write it down: it unlocks your secret key. Type it back with single spaces between the words. You now have `keys\pqmax.pub` (share it) and `keys\pqmax.key` (keep it).

```powershell
.\pqmax.exe keygen
```

```text
Profile: max or standard? [max]
Add a signing key? [y/N]
```

**2. Encrypt a file.** pqmax uses the public key in `keys`. This writes `redacted.pqx`.

```powershell
Use [e or encrypt]
.\pqmax.exe encrypt .\report.pdf
```

```powershell
# or name the key path
.\pqmax.exe encrypt -r .\keys\pqmax.pub .\report.pdf
```

**3. Decrypt it.** pqmax offers the secret key in `keys`, then asks for the passphrase.

Files are restored to their original name. If a file with that name already exists, pqmax stops with an error and writes nothing.

```powershell
Use [d or decrypt]
.\pqmax.exe decrypt .\redacted.pqx
```

```text
Use keys found at keys\pqmax.key? [Y/n]
```

```powershell
# or name the key path
.\pqmax.exe decrypt -i .\keys\pqmax.key .\redacted.pqx
```

</details>

<details>
<summary><b>Signing: prove a file came from you</b></summary>
<br>

Signing proves who sent a file and that nobody changed it. Your secret key adds a signature when you encrypt, and the receiver checks it with your public key. Max signs three ways (ML-DSA-87, SLH-DSA and ECDSA P-521), and every signature must check out.

**1. Make keys with signing.** Answer `y`.

You now have `keys\pqmax-with-sig.key`, which also signs, and `keys\pqmax-with-sig.pub`, which lets others check your signature.

```powershell
.\pqmax.exe keygen
```

```text
Profile: max or standard? [max]
Add a signing key? [y/N] y
```

**2. Encrypt and sign.** Answer `y` when pqmax asks to sign.

To send a file to someone else, put their public key after `-r`.

```powershell
Use [e or encrypt]
.\pqmax.exe encrypt .\report.pdf
```

```text
Sign with keys\pqmax-with-sig.key? [y/N] y
```

```powershell
# or name the key path
.\pqmax.exe encrypt -r .\keys\pqmax-with-sig.pub --sign .\keys\pqmax-with-sig.key .\report.pdf
```

**3. Decrypt and check the signature.**

The file is written only if every signature checks out. pqmax checks it against the signing public keys in `keys`: put the sender's `.pub` there, or name it with `--signer`.

```powershell
Use [d or decrypt]
.\pqmax.exe decrypt .\redacted.pqx
```

```powershell
# or name the key path
.\pqmax.exe decrypt -i .\keys\pqmax-with-sig.key --signer .\keys\pqmax-with-sig.pub .\redacted.pqx
```

</details>

All commands and options: [docs/USAGE.md](docs/USAGE.md), or `.\pqmax.exe <command> --help`.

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
