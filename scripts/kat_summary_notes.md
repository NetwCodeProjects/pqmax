## Verdict per SPEC §3 algorithm

"Passed" means official vectors ran through the shipped library build with zero failures. Not-reachable and missing items are never counted as passed.

| SPEC §3 algorithm | Profile | Verdict | Evidence rows above |
|---|---|---|---|
| ML-KEM-1024 | both | passed | aws-lc-rs decapsulation 25 + VAL 10; key checks 10 + 10 (on use). keyGen and deterministic encaps are not reachable in aws-lc-rs; liboqs and ml-kem reach keyGen (25 each) |
| ECDH P-384 / P-521 | Standard / Max | passed | CAVP CDH 25 + 25; public-key validation PKV 12 + 12, ACVP keyVer 3 + 3 |
| HKDF-SHA-384 / SHA-512 | Standard / Max | passed | ACVP KDA-HKDF 100 single + ~200 multi each; RFC 5869 7/7 (SHA-256/SHA-1) |
| AES-256-GCM | both | passed | CAVP 375 encrypt + 375 decrypt (96-bit IV, 128-bit tag) |
| HMAC-SHA-384 / SHA-512 | Standard / Max | passed | ACVP 150 + 150 |
| ECDSA P-384/SHA-384, P-521/SHA-512 | Standard / Max | passed | CAVP sigVer 15 + 15; ACVP P-521 sigVer 7. sigGen not reachable (randomized k) |
| ML-DSA-87 | both | passed (thin verify coverage) | keyGen 25; sigVer 1 + sigGen signatures verified 2 (empty context). Non-empty context: the bundled FIPS module 4 refuses it (42 calls returned Err); pre-hash, internal and external-mu are not exposed |
| SLH-DSA-SHAKE-256s | Max | passed (after OI-6 patch) | sigVer 10 via liboqs; sigGen expected signatures verified 14; keyGen root consistency 10 (not a KAT); pqmax 29,792-byte length gate 4/4 (construction check, not a KAT). Failing pre-patch run kept: `evidence/m1/kat-gate-stop-slh-dsa.txt` |
| FrodoKEM-1344-SHAKE (salted) | Max | passed | 100/100 decapsulation, .rsp version-matched |
| Classic McEliece-8192128 (non-f) | Max | passed | 10/10 decapsulation, .rsp version-matched |
| HQC-256 (liboqs HQC-5) | Max | passed | 100/100 decapsulation, .rsp version-matched |
| KMAC256 | Max | passed | SP 800-185 samples 3/3 (+ KMAC128 3/3); ACVP 1 byte-aligned case; 799 bit-length cases not reachable |
| XChaCha20 | Max | passed | draft A.3.2 keystream + ciphertext 4/4; HChaCha20 §2.2.1 1/1 |
| XChaCha20-Poly1305 | Max | passed | draft A.3.1 seal, open, tamper 3/3 |
| Serpent-256 (CTR) | Max | passed | NESSIE 1284/1284; CTR construction check 5/5 (4 chunk indices + 1 Serpent-128 guard; not a KAT) |
| SHA-384, SHA-512, SHA3-512 | both | passed | ACVP byte-aligned AFT 132 / 1024 / 86, MCT 100 each, LDT 4 each (1–8 GiB). Bit-length AFT not reachable |
| Argon2id | Max | passed | RFC 9106 §5.3 (32 KiB); §5.1 Argon2d and §5.2 Argon2i also pass. No 2 GiB run in M1 |
| **PBKDF2-HMAC-SHA-384 / SHA-512** | Standard / Max | **official vectors missing** | No NIST or IETF vector set for these hashes was found (ACVP json-files PBKDF is SHA2-224 only, unreachable). Ran RFC 7914 PBKDF2-HMAC-SHA-256 2/2 and a cross-check vs RustCrypto `pbkdf2` 680 + 680. Wycheproof not on the allowed-origin list (Director, 2026-12-14); for the owner at M1 close |
| Random numbers (AWS-LC DRBG, BCryptGenRandom) | both | no KAT | Not listed in SPEC §9.1; the DRBG is internal to the module and has no reachable KAT API |

## liboqs version match

For each .rsp file, SHA-256 of the body as liboqs `tests/kat_kem.c` prints it (header dropped; McEliece first 10 entries, others 100) equals the `kats.json` "all" digest in liboqs 2966c35 (`OQS |` lines in kat-results.txt):

| Algorithm | .rsp file | Digest (= kats.json "all") | Upstream pin in liboqs |
|---|---|---|---|
| FrodoKEM-1344-SHAKE (salted) | `frodokem/PQCkemKAT_43088_shake.rsp` | 68f8cc3c39c631a0b8652c6071d49aebb6cb7ec1b49ee94b24270a4b8c3e0033 | PQCrypto-LWEKE a2f9dec8 |
| Classic McEliece-8192128 | `mceliece/mceliece8192128-kat_kem.rsp` | 8c6a912012c40331c1ba27509a08e725be5b25e860dcdaef75bfaa4069d8ac9f | SUPERCOP-20221025 (KAT package 20221023) |
| HQC-5 (HQC-256) | `hqc/PQCkemKAT_7333.rsp` | 8eda7cc337fb4c279f0c1199ececb142406735449faed24a9047b38956de7805 | pqc-hqc/hqc 161cd4f (spec 2025-08-22) |

Method: safe-API decapsulation only (secret key and ciphertext from bytes, `decapsulate`, compare the shared secret). The kats.json digest is used only to prove which implementation version the files belong to; it does not replace the decapsulation KAT.

## Missing or not-applicable vector sets

- PBKDF2-HMAC-SHA-384/512: missing (above).
- ACVP json-files demo coverage: AES-GCM is AES-128 only, KAS-ECC-SSC has K-curves only, ECDSA sigVer has no P-384/SHA2-384 group. NIST CAVP files were used for those algorithms instead.
- NESSIE host www.cosic.esat.kuleuven.be refused connections; the same NESSIE file was taken from co-author E. Biham's site.
