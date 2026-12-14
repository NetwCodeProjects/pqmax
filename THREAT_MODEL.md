# pqmax threat model

Scope: pqmax version 1 (format v1, SPEC.md §2), as built in this repository on Windows 11 x86-64. Every number is labelled measured (this PC: Windows 11 Pro 10.0.26300, 16 logical CPUs, 16 GB RAM), estimated, or cited.

Cryptographic module: AWS-LC FIPS-branch 4.3.0 in FIPS mode; not a CMVP-validated configuration on this PC; ML-DSA-87 is not an approved service.

## Assets

| Asset | Where it lives |
|---|---|
| File contents | `.pqx` payload: chunked AEAD (Standard AES-256-GCM; Max XChaCha20 → Serpent-256-CTR → AES-256-GCM) |
| File name, timestamps | Encrypted metadata record in chunk 0 |
| File size | Standard: visible (to within one 16-byte tag per 64 KiB chunk). Max: Padmé-padded (at most 12 % overhead, cited: Nikitin et al., PETS 2019) |
| Secret keys | `.key` files: an ordinary pqmax file encrypted to one password stanza. Decrypted in memory only and zeroized on drop |
| Passphrases, key files | Never stored. Only the factors used are recorded, never their values |
| Who a file is for | Stanzas carry no names or fingerprints. The signer is visible only after decryption |
| Authenticity | Header MAC(s), per-chunk tags, file tag; optional signatures (Standard ML-DSA-87 + ECDSA P-384; Max + SLH-DSA-SHAKE-256s, ECDSA P-521) |

## Adversaries (SPEC §2)

pqmax protects against:
- an attacker who holds the encrypted file, including one with a future large quantum computer ("harvest now, decrypt later");
- an attacker who can change, cut, reorder, swap or append to the file (all detected; no plaintext released);
- a cryptanalytic break of any single algorithm family in the Max profile;
- password cracking on GPUs and dedicated hardware (Max profile);
- leaking the file's name, timestamps or exact size (both profiles hide the name and time; Max also pads the size).

Evidence: tamper suites (Standard exhaustive single-bit flips; Max per-field flips, owner rule), truncation, reordering and swap cases, coverage-guided fuzzing of every parser and the decrypt path, and official known-answer vectors for every algorithm (`evidence/m1`–`m4`, `reports/final-report.md`).

## Out of scope

Out of scope (SPEC §2, word for word): a compromised PC (malware, keyloggers), memory forensics while the tool is running, coercion, deniability (hiding that a file is encrypted), and local timing side channels beyond what the libraries already defend.

## Known risks and limits

**HQC-256 (Max) is not constant-time upstream (CVE-2025-52473).** The pinned liboqs 2966c35 (HQC v5.0, 2025-08-22) removed the 0.14.0 `-O0` mitigation. Upstream's own constant-time records list HQC-5 under *issues*: 19 Valgrind suppressions for secret-dependent branches, by KEM function **keypair 5, enc 6, dec 8**. They include `find_peaks` (Reed-Muller decode), `compute_error_values` (Reed-Solomon decode) and fixed-weight sampling (`docs/HQC-CVE-REVIEW.md`).
- The advisory's scope is "Clang 17-20 … above -O0", and pqmax builds HQC with MSVC. That argument does **not** clear the risk: the branches are in the source, and no constant-time measurement of the MSVC object code exists (Valgrind does not run on Windows).
- CVE-2025-48946 (HQC design flaw) has no upstream patch statement. Its mechanism is absent from the pinned code by code comparison.
- M4 recheck (2026-12-14): there is still no upstream fix. liboqs 0.17.0 moved to HQC v5.1, which is not interoperable with v5.0, and upstream tracks further, unpublished constant-time findings (issue #2727).
- Owner decision (msg 274): HQC stays in Max as an **uncredited** extra layer. A leak of the HQC secret alone does not expose a file, because ML-KEM-1024, FrodoKEM-1344, Classic McEliece-8192128 and ECDH P-521 still protect the key.

**Classic McEliece is leaving liboqs (OI-4).** liboqs 0.17.0 turns it off by default, and 0.18.0 plans to remove it (cited, liboqs release notes). pqmax keeps it on the pinned liboqs 2966c35. A future liboqs upgrade may need another source or an owner decision.

**SLH-DSA short-signature read (liboqs #2587, not in 2966c35).** pqmax refuses any SLH-DSA-SHAKE-256s signature that is not exactly 29,792 bytes before liboqs sees it. The length gate stands in for the missing upstream fix.

**Key-derivation denial of service.** A hostile file can make the passphrase holder wait. Every limit is checked before any derivation:
- Standard: at most 4 password stanzas, each PBKDF2 ≤ 2^26 iterations, about 2.6 min worst case (estimated: 4 × 36–39 s, from 0.32–0.35 s measured at 600,000 iterations).
- Max: at most 4 stanzas, each Argon2id ≤ 4 GiB and t ≤ 16, then PBKDF2 ≤ 2^26, **about 6 min** worst case at up to 4 GiB per derivation (estimated, FORMAT.md §16.3, from 6.07–6.91 s measured per floor derivation).
- Public-key decryption runs no password derivation.

**Power loss during decryption.** pqmax writes to `.pqmax-tmp-<16 hex>` (delete-on-close) and links the final name only after every check passes. Ctrl+C, a kill and every tamper case leave nothing (tested). A power loss or OS crash before the handle closes can leave the temporary file. It holds **unverified, partial plaintext**. Delete such files by hand.

**DLL search path.** `pqmax.exe` loads `aws_lc_fips_0_14_5_crypto.dll`. In the packaged layout (`scripts/package.ps1`), Windows takes the DLL from the exe's folder even with a decoy first on PATH or in the current folder (tested). A developer build run without the DLL beside it searches PATH, so a planted DLL there would be loaded. Ship and run the packaged folder.

**WS2_32.** The FIPS DLL imports WS2_32 because AWS-LC carries BIO socket code (`bio/socket.c`, `connect.c`, `dgram.c`, `socket_helper.c`). pqmax.exe imports none of those functions and no `BIO_*` function, so no socket call is reachable from pqmax (`evidence/m3/fips-dll-boundary-and-ws2_32.txt`). pqmax has no network code.

**Static C runtime.** pqmax.exe, the FIPS DLL and liboqs each link the static MSVC C runtime (OI-7). A C runtime security fix therefore needs a rebuild of pqmax; Windows Update does not deliver it.

**ML-DSA-87 with an empty context only.** pqmax signs and verifies with an empty context string. The bundled FIPS module refuses non-empty contexts. ML-DSA-87 is not an approved service on the CMVP certificates.

**Standard does not hide size.** Only Max pads (Padmé). A Standard file reveals the plaintext length to within the chunk overhead.

**FIPS claim and CMVP.** CMVP certificates #5298 and #5314 cover AWS-LC FIPS **3.1.0**, tested on Amazon Linux 2023 only, with vendor-affirmed environments "N/A for this module" (cited, Security Policies). This PC runs Windows 11 with the **4.3.0** module (aws-lc-fips-sys 0.14.5).
- No porting claim applies: Windows is not a listed or vendor-affirmed environment, and the module version differs.
- The configuration therefore does not match a certified one. FIPS mode is on (pqmax checks `try_fips_mode` before every operation), but that is a property of the build, not a validation.
- SPEC §4's "AWS-LC FIPS 3.0 module" is inaccurate: the certificates name 3.1.0 (OI-2).

**Max KDF construction is a stated design assumption.** The Max KEK is HKDF-SHA-512 XOR KMAC256 (SPEC §6.2).
- The KMAC term uses key = IKM and data = salt ‖ info. That is **not** SP 800-56C Rev. 2 §4.1 Option 3 (key = salt).
- The HKDF term alone carries the SP 800-56C structure.
- The claim that the XOR combination is at least as strong as the stronger term is a design assumption of the SPEC. pqmax does not prove it and claims no credit for the KMAC term.

**YubiKey.** The factor sits behind a trait whose only implementation is a test double. It is untested on hardware, and `--yubikey` is refused.

**Passphrases.** Typed passphrases need 20 or more characters, and their strength is the user's. A generated passphrase draws uniformly from the 7,776-word EFF Large Wordlist: 8 words ≈ 103 bits (Standard), 10 words ≈ 129 bits (Max). Max without a key file accepts generated passphrases only.

**Randomness.** Standard uses the AWS-LC DRBG. Max mixes the AWS-LC DRBG with the OS generator (`ProcessPrng` through `getrandom`, the primitive behind BCryptGenRandom) through SHA-512, so it is unpredictable if either source is. The mix claims no FIPS credit.
