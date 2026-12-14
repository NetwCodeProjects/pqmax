# pqmax file format, version 1

Byte-exact layout of pqmax files and keys (SPEC §5–§6). This document covers the **Standard** profile, implemented in milestone M2. Max-profile sections are marked **M3** and are not implemented yet; an M2 build refuses Max files, keys and stanzas with "unsupported" (exit 4).

Implementation: `crates/pqmax-core` (`format.rs` §2–§4, `keys.rs` §5, `payload.rs` §6–§8). Golden files that must keep decrypting byte-exactly: `tests/golden/standard/` (§11).

Cryptographic module: AWS-LC FIPS-branch 4.3.0 in FIPS mode; not a CMVP-validated configuration on this PC; ML-DSA-87 is not an approved service. (aws-lc-rs 1.20.0 with feature `fips`; see `docs/DECISIONS.md` OI-2.)

## 1. Conventions

- Integers are unsigned and big-endian unless stated (`u8`, `u16`, `u32`, `u64`; `i64` is two's complement).
- `‖` is concatenation. Labels are ASCII with no terminator, e.g. `"pqmax v1 standard"` is 17 bytes.
- Every length is fixed by the type or bounded before anything is allocated. Unknown values (types, flags, fields) are refused, never skipped.
- SHA-512, SHA3-512, HKDF-SHA-384 (RFC 5869), HMAC-SHA-384, PBKDF2-HMAC-SHA-384 (SP 800-132), AES-256-GCM (SP 800-38D, 96-bit nonce, 128-bit tag), ML-KEM-1024 (FIPS 203), ML-DSA-87 (FIPS 204, pure, empty context), ECDH and ECDSA on P-384 (SP 800-56A, FIPS 186-5). All of them come from aws-lc-rs; pqmax implements none.
- EC points are uncompressed SEC1 (`0x04 ‖ X ‖ Y`, 97 bytes for P-384). EC private scalars are 48-byte big-endian.

## 2. File layout and header

A file is:

```
header ‖ chunk_0 ‖ … ‖ chunk_{n-1} ‖ file_tag (48) ‖ [signature_block (4,803) if flag 0x01]
```

Header (cleartext, authenticated by the header MAC):

| Offset | Length | Field | Value / rule |
|---:|---:|---|---|
| 0 | 8 | magic | `50 51 4D 41 58 1A 0A 00` ("PQMAX", then 0x1A 0x0A 0x00 to catch text-mode damage) |
| 8 | 2 | format version | `1`; any other value: "unsupported" |
| 10 | 1 | profile | `1` Standard; `2` Max (**M3**, refused); anything else: malformed |
| 11 | 1 | flags | bit 0 (`0x01`) signed; bit 1 (`0x02`) secret-key file (§5.3); other bits must be 0 |
| 12 | 32 | file salt | random; HKDF salt for every public-key stanza KEK (§4.1) |
| 44 | 32 | payload salt | random; HKDF salt for the file keys (§4.4) |
| 76 | 4 | chunk size | `65536` (plaintext bytes per chunk); any other value: malformed |
| 80 | 2 | stanza count | `1..=64` |
| 82 | … | stanzas | `count` stanzas, §3 |
| … | 48 | header MAC | HMAC-SHA-384(header-MAC key, every header byte before this field), §4.5 |

Max adds a 16-byte XChaCha20 file nonce to the header (**M3**).

`header_hash` = SHA-512(every header byte from offset 0 up to and including the header MAC). It is the AAD of every chunk and of the signature block, the first input to the file tag, and part of the signed message.

No recipient names or fingerprints appear in the header. A public-key stanza does not say which key it is for. The decrypter finds out by trying it (§4.6).

## 3. Recipient stanzas

Each stanza is `type u8 ‖ length u32 ‖ body`. The length must equal the fixed body length of the type exactly. A different length is malformed even if the extra bytes are zero.

| Type | Profile | Body length | Meaning |
|---:|---|---:|---|
| `0x01` | Standard | 1,745 | public-key stanza, §3.1 |
| `0x02` | Standard | 116 | password stanza, §3.2 |
| `0x11` | Max | — | public-key stanza (**M3**); an M2 build refuses it as "unsupported" |
| `0x12` | Max | — | password stanza (**M3**); an M2 build refuses it as "unsupported" |
| other | — | — | malformed |

A file may contain at most **4 password stanzas** (§3.3). A secret-key file (flag `0x02`) may contain password stanzas only.

### 3.1 Public-key stanza (type 0x01)

| Body offset | Length | Field |
|---:|---:|---|
| 0 | 1,568 | ML-KEM-1024 ciphertext `ct` |
| 1,568 | 97 | ephemeral ECDH P-384 public key `eph_pub` (fresh per stanza) |
| 1,665 | 80 | `wrapped` = AES-256-GCM(KEK, nonce 0, AAD empty, FK) = 64-byte ciphertext ‖ 16-byte tag |

Sender, for recipient public bundle `R` (§5.1):

1. `(ct, ss_mlkem)` = ML-KEM-1024.Encaps(`R.mlkem_ek`). The FIPS 203 §7.2 input check runs inside `encapsulate`, so a malformed key is refused on use (exit 6).
2. `(e, eph_pub)` = fresh P-384 key pair; `ss_ecdh` = ECDH(`e`, `R.ecdh_pub`), 48 bytes. The point is validated on use.
3. KEK as in §4.1; `wrapped` as in §4.3.

### 3.2 Password stanza (type 0x02)

| Body offset | Length | Field |
|---:|---:|---|
| 0 | 32 | PBKDF2 salt (random, per stanza) |
| 32 | 4 | iteration count `u32` |
| 36 | 80 | `wrapped` = AES-256-GCM(PK, nonce 0, AAD empty, FK) |

`PK` = PBKDF2-HMAC-SHA-384(passphrase bytes, salt, iterations, 32 bytes). The passphrase bytes are the UTF-8 text exactly as entered. When it is read from `--passphrase-file`, one trailing `\n` or `\r\n` is removed.

In a file with one password stanza as the first stanza, the iteration count is at file offset 82 + 5 + 32 = **119**.

### 3.3 PBKDF2 bounds, checked before any derivation

| Bound | Value | Why |
|---|---:|---|
| Floor | 600,000 | SPEC §3 (Standard password row) |
| Ceiling | 67,108,864 (2^26) | Bounds the work a tampered or hostile header can demand. Estimated about 39 s per stanza here (from the measured 600,000 iterations ≈ 0.35 s; `evidence/m2`) |

- The **parser** rejects a count outside `[floor, ceiling]` before any key derivation, with an error naming the stanza and the field: `password stanza refused: stanza 0: iterations 599999 below the floor 600000` (exit 5). Measured refusal time: under 15 ms including file I/O (`evidence/m2/test-results.txt`, `TAMPER | stored iterations …`).
- The **encoder** refuses to write a count outside the bounds.
- **Calibration** (`pqmax keygen`, `pqmax encrypt --password`): time 200,000 iterations on this PC, scale to 1 s, add 10 %, round up to a multiple of 1,000, then clamp to `[floor, ceiling]`. Measured on this PC (M2): 2,049,000 iterations. The ceiling is therefore about 33× the calibrated count (calibration margin; measured count, ratio computed).
- **At most 4 password stanzas per file.** The parser counts them while reading the stanza types and refuses the 5th before any key derivation: `password stanza refused: header: 5 password stanzas (max 4)` (exit 5; measured 7.7 ms including file I/O). The encoder refuses more than 4 passphrase recipients. A hostile file can therefore make the passphrase holder wait at most 4 × the ceiling, about 2.4–2.6 min (estimated: 4 × 36–39 s, from 0.32–0.35 s measured at 600,000 iterations on this PC, Windows 11 x86-64, 16 logical CPUs). See §10, choice 7.

Passphrases for new stanzas and new secret-key files: at least 20 characters (Unicode scalar values) in Standard, refused otherwise (exit 10). The SPEC's other option, a generated 8-word passphrase, waits for the wordlist decision (§10, choice 9).

### 3.4 Max stanzas (M3)

Max public-key stanzas carry the ML-KEM-1024, FrodoKEM-1344-SHAKE, Classic McEliece-8192128 and HQC-256 ciphertexts, an ECDH P-521 ephemeral key, a 24-byte XChaCha20 nonce and the double-wrapped FK. Max password stanzas carry Argon2id and PBKDF2-HMAC-SHA-512 parameters and the factor flags. The layout is defined in M3.

## 4. Key schedule (Standard)

### 4.1 Key-encryption key (public-key stanza)

```
IKM  = ss_mlkem (32) ‖ ss_ecdh (48)                           // CNSA-approved secret first (SP 800-56C Rev. 2 hybrid form)
info = "pqmax v1 standard" ‖ SHA-512(ct ‖ eph_pub) ‖ fingerprint(R)   // 17 + 64 + 64 = 145 bytes
KEK  = HKDF-SHA-384(salt = file salt, IKM, info, L = 32)
```

`fingerprint(R)` is the recipient's fingerprint (§5.2). Binding it into `info` means a stanza opens only for the key it was made for.

### 4.2 Password key

`PK` as in §3.2.

### 4.3 File key and wrapping

`FK` = 64 random bytes from the AWS-LC generator, one per file. Every stanza wraps the same FK with AES-256-GCM, nonce = 12 zero bytes, empty AAD. Nonce 0 is safe because every KEK and PK is used for exactly one encryption: each comes from a fresh KEM secret, or from a fresh random PBKDF2 salt.

### 4.4 File keys

HKDF-SHA-384 with salt = payload salt, IKM = FK. Each key is a separate HKDF call with its own label as `info`:

| Key | Label (`info`) | Length |
|---|---|---:|
| header-MAC key | `"pqmax v1 standard header-mac"` | 48 |
| payload key (AES-256-GCM) | `"pqmax v1 standard payload aes-256-gcm"` | 32 |
| file-tag key (HMAC-SHA-384) | `"pqmax v1 standard file-tag"` | 48 |
| signature-block key (AES-256-GCM) | `"pqmax v1 standard signature-block"` | 32 |

### 4.5 Header MAC

`HMAC-SHA-384(header-MAC key, header[0 .. len-48])`, verified with a constant-time compare (`aws_lc_rs::hmac::verify`).

### 4.6 Opening a file

The stanzas are tried in order. A public-key stanza that does not open is not an error yet: decapsulation gives the implicit-rejection secret, ECDH runs, and the GCM unwrap fails. The same holds for a password stanza whose unwrap fails. The first stanza that unwraps yields FK. The file keys are then derived and the header MAC is verified. A MAC failure is final ("header", exit 7). If no stanza opens, the result is "key" (exit 6).

## 5. Keys

### 5.1 Public bundle (`.pub` file)

| Offset | Length | Field |
|---:|---:|---|
| 0 | 8 | magic `"PQMAXPUB"` |
| 8 | 2 | bundle version `1` |
| 10 | 1 | profile (`1` Standard; `2` Max is **M3**, refused) |
| 11 | 1 | flags: `0x01` signing keys present; other bits must be 0 |
| 12 | 1,568 | ML-KEM-1024 encapsulation key (aws-lc-rs `kem::ML_KEM_1024`) |
| 1,580 | 97 | ECDH P-384 public key (aws-lc-rs `agreement::ECDH_P384`) |
| 1,677 | 2,592 | ML-DSA-87 public key (aws-lc-rs `signature::ML_DSA_87`), only if signing |
| 4,269 | 97 | ECDSA P-384 public key (aws-lc-rs `ECDSA_P384_SHA384_FIXED_SIGNING`), only if signing |

Total length: exactly 1,677 bytes, or 4,366 bytes with signing keys. Both EC points must start with `0x04`. `.pub` files over 64 KiB are refused before they are read.

### 5.2 Fingerprint

`fingerprint` = SHA3-512(canonical public bundle bytes, §5.1). It is shown as 128 lowercase hex characters, and in a short form: the first 32 hex characters in groups of 4 (`a5c5 5d49 eb4d 0e76 6a56 7f31 40e1 529f`).

### 5.3 Secret bundle and secret-key file (`.key`)

Secret bundle (never written in the clear):

| Field | Length |
|---|---:|
| magic `"PQMAXSEC"` | 8 |
| bundle version `1` | 2 |
| public-bundle length `u32` | 4 |
| public bundle (§5.1) | 1,677 or 4,366 |
| ML-KEM-1024 decapsulation key (FIPS 203 expanded form, as aws-lc-rs exports it) | 3,168 |
| ECDH P-384 private scalar | 48 |
| ML-DSA-87 seed ξ (only if signing; FIPS 204 KeyGen seed, expanded by aws-lc-rs `PqdsaKeyPair::from_seed`) | 32 |
| ECDSA P-384 private scalar (only if signing) | 48 |

On load, every secret part is checked against the public part. Any mismatch fails the load as malformed:

- the ek embedded in dk (bytes 1,536..3,104) equals the public ek;
- the ECDH public key computed from the scalar equals the public key;
- the ML-DSA-87 public key from the seed equals the public key;
- the ECDSA key pair is rebuilt from both halves.

The **secret-key file** is an ordinary pqmax file (§2) with flag `0x02`, password stanzas only, and metadata name `"pqmax-secret-key"`. Its contents are the secret bundle. It is decrypted in memory only. `pqmax decrypt` refuses to write it to disk (exit 4), and a normal file presented as a key file is refused.

## 6. Payload

### 6.1 Metadata record and plaintext stream

Plaintext stream = metadata record ‖ file contents. Max also appends Padmé padding (**M3**).

Metadata record = `u32 record_length ‖ field ‖ field ‖ field`. Each field is `tag u8 ‖ length u16 ‖ value`. Version 1 has exactly these three fields, in this order:

| Tag | Field | Value length | Value |
|---:|---|---:|---|
| `0x01` | name | 1..=1,024 | UTF-8 file name, no path |
| `0x02` | size | 8 | `u64` content length in bytes |
| `0x03` | mtime | 12 | `i64` seconds since 1970-01-01 UTC ‖ `u32` nanoseconds (< 10^9) |

The following are refused (exit 7, "metadata"):

- a different tag;
- a field out of order;
- a field of the wrong length;
- a byte left over inside the record;
- a record longer than its maximum;
- content whose length differs from `size`.

The restored name must be a plain Windows file name. These are refused:

- `/`, `\`, `:`, `*`, `?`, `"`, `<`, `>`, `|` and control characters;
- `.` and `..`;
- a trailing space or dot;
- device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`, with or without an extension);
- the `.pqmax-tmp-` prefix.

The metadata record is encrypted inside chunk 0, so the name and times never appear in clear. Standard does not hide the size: the file length reveals it to within the record length.

### 6.2 Chunks

The stream is cut into chunks of 65,536 plaintext bytes; the last chunk is shorter or equal. The stream is never empty, because the record is at least 34 bytes. Chunk `i` (from 0) is:

```
nonce_i    = [0x00 0x00 0x00] ‖ u64 i ‖ last      // 88-bit big-endian index, then 0x01 on the last chunk, else 0x00
chunk_i    = AES-256-GCM(payload key, nonce_i, AAD = header_hash, plaintext_i)  = ciphertext ‖ 16-byte tag
```

A full chunk is 65,552 bytes. The decrypter computes the chunk count from the file length, without a stored count:

```
payload_bytes = file_length − header_length − 48 − (signed ? 4,803 : 0)
n             = ceil(payload_bytes / 65,552),  last chunk = payload_bytes − (n−1)·65,552,  which must be ≥ 17
```

The last-chunk flag in the nonce exposes truncation at a chunk boundary, and a chunk moved to the end. The index exposes reordering, dropping and duplication. The header hash in the AAD exposes moving chunks between files.

### 6.3 File tag

`file_tag` = HMAC-SHA-384(file-tag key, header_hash ‖ chunk_0 ‖ … ‖ chunk_{n-1}), where each chunk counts with its GCM tag. It is 48 bytes, stored after the last chunk, and compared in constant time (`subtle`).

### 6.4 Signature block (flag 0x01)

```
message   = "pqmax v1 sig" ‖ header_hash ‖ file_tag                    // 12 + 64 + 48 = 124 bytes
plain     = signer fingerprint (64) ‖ ML-DSA-87 signature (4,627) ‖ ECDSA P-384/SHA-384 signature, fixed r ‖ s (96)   // 4,787 bytes
block     = AES-256-GCM(signature-block key, nonce 0, AAD = header_hash, plain)   // 4,803 bytes
```

- ML-DSA-87 is the pure form with an empty context, hedged by aws-lc-rs.
- The signature-block key is used once per file, so nonce 0 is safe.
- The block hides the signer from anyone without the file key.
- Verification needs the signer's public bundle (`--signer <pub>`). Its fingerprint must equal the stored one, and **both** signatures must verify. The error says which signature failed.
- An unsigned file given `--signer` is refused, and so is a signed file given no `--signer` (exit 8).

## 7. Decryption checks, errors and exit codes

The decrypter checks these in order and stops at the first failure:

1. magic, version, profile, flags, salts, chunk size, stanza count;
2. each stanza: type and exact length, and PBKDF2 bounds for a password stanza (none of this derives a key);
3. secret-key flag against the operation;
4. signer requirements;
5. layout from the file length;
6. stanzas (§4.6), then the header MAC;
7. chunks in order: each GCM tag, and the metadata record in chunk 0;
8. the file tag;
9. the signature block;
10. no trailing byte;
11. content length equal to `size`.

| Exit | Class | Example message (`cause` line) |
|---:|---|---|
| 0 | success | |
| 2 | usage | clap usage error |
| 3 | I/O | `opening …: The system cannot find the file specified.` |
| 4 | malformed / unsupported / truncated | `malformed input: magic: not a pqmax file`; `unsupported: profile Max is implemented in milestone M3 …` |
| 5 | KDF parameters | `password stanza refused: stanza 0: iterations 1 below the floor 600000` |
| 6 | key | `key: no recipient stanza opens with the supplied key or passphrase` |
| 7 | integrity | `header: …`, `chunk 1: authentication failed …`, `file tag: …`, `metadata: …` |
| 8 | signature | `signature: verification failed (ML-DSA-87 ok, ECDSA P-384 FAILED)` |
| 9 | output exists | `output exists: …` (never overwritten) |
| 10 | passphrase | `passphrase: at least 20 characters are required (Standard profile)` |
| 11 | crypto library | `cryptographic library failure: …` |

Each error prints three lines on stderr: `pqmax: <operation> failed`, `cause …` and `remedy …`. Messages never contain keys, passphrases or plaintext. A test checks that the passphrase never appears in any message.

## 8. Safe output

- Decryption writes to `.pqmax-tmp-<16 hex>` in the destination folder. On Windows the file is opened with `FILE_FLAG_DELETE_ON_CLOSE` and full sharing.
- Only after every check in §7 has passed does pqmax:
  1. set the modified time;
  2. flush (`FlushFileBuffers`);
  3. add the final name as a hard link, which fails if that name exists;
  4. close the handle. Windows then removes the temporary name and the final name remains.
- On any error, on Ctrl+C or on a process kill, the handle closes and Windows deletes the temporary file. No output appears. Tested: every tamper case, a real CTRL_C_EVENT during a 1 GiB decrypt, and TerminateProcess during a 1 GiB decrypt.
- **Limit:** a power loss or an OS crash before the handle closes can leave a `.pqmax-tmp-*` file. It holds a partial plaintext of a file whose integrity was not yet verified. Delete such files by hand.
- Existing files are never overwritten. With `-o <file>` the exact path is used. With `-o <folder>`, or no `-o`, the stored name is restored in that folder (default: the current folder).

## 9. Max profile (M3)

Not implemented in M2. The format reserves the following, so Max needs no new version:

- profile code `2`;
- stanza types `0x11` and `0x12`;
- a 16-byte XChaCha20 file nonce in the header;
- `header_hash` = SHA-512 ‖ SHA3-512 of the header;
- header MACs: HMAC-SHA-512 and KMAC256;
- HKDF-SHA-512 XOR KMAC256 key derivation;
- XChaCha20 → Serpent-256-CTR → AES-256-GCM per chunk;
- a KMAC256 file tag;
- Padmé padding, checked as zeros;
- ML-DSA-87 + SLH-DSA-SHAKE-256s + ECDSA P-521 signatures;
- Argon2id → PBKDF2-HMAC-SHA-512 with key-file and YubiKey factors.

Byte layouts follow in M3.

## 10. Open choices and their reasons

1. **Signer identification (`--signer`).** The signature block holds only the signer's fingerprint (SPEC §6.6), so the verifying public key must come from the user. `pqmax decrypt` therefore takes `--signer <pub>`. This flag is an addition to SPEC §7. Embedding the signer's public key would add about 2.7 KB and would not make the signer any more trustworthy.
2. **Chunk count from file length.** There is no stored count; the last-chunk flag and the file tag make truncation and extension detectable. This follows age/STREAM.
3. **Iteration ceiling 2^26.** It is about 33× the calibrated count on this PC. That leaves room for faster PCs and higher targets, while bounding hostile work to about 39 s per stanza (estimated).
4. **Exact stanza lengths.** A length field that must equal the type's fixed length gives no room for hidden bytes and no ambiguity in parsing.
5. **Nonce 0 for key wraps and the signature block.** Each key is single-use (SPEC §6.2 step 5, §6.6).
6. **Metadata fields fixed and ordered.** Unknown fields are refused (SPEC §6.5), so a future field needs a new format version, not a silent skip.
7. **At most 4 password stanzas per file** (Director, 2026-12-14). Decrypting with a passphrase tries every password stanza. Without a limit, a hostile file with 64 stanzas at the ceiling could demand about 40 min (estimated). With the limit the worst case is 4 × the ceiling, about 2.6 min (estimated). Rejected alternatives: a cap on total iterations across stanzas (couples stanzas calibrated on different machines and is harder to explain), and documentation only (leaves the 40-min case). Four passphrases per file is ample for one user. The 64-stanza total, the 600,000 floor and the 2^26 per-stanza ceiling are unchanged.
8. **Temporary-file name.** The name starts with a dot and the file is deleted on close. The Windows HIDDEN attribute is not used, because attributes belong to the file and the committed hard link would inherit it.
9. **Generated passphrases.** The EFF large wordlist is needed for `pqmax passphrase` and for 8-word passphrases. The crates.io package `eff-wordlist` is AGPL-3.0 and pulls in `rand`, so it was not adopted. Fetching the list from eff.org is outside the mission's allowed download sources and awaits the owner's decision (via the Director, 2026-12-14). Until then the command reports "unsupported" and users type at least 20 characters.
10. **FIPS module as a DLL.** On Windows, aws-lc-fips-sys builds the FIPS module as `aws_lc_fips_0_14_5_crypto.dll`. `scripts/package.ps1` ships it next to `pqmax.exe` with SHA-256 sums.

## 11. Worked example: `tests/golden/standard/public-key.pqx`

| Offset | Length | Field | Value in the golden file |
|---:|---:|---|---|
| 0 | 8 | magic | `PQMAX\x1a\n\0` |
| 8 | 2 | version | 1 |
| 10 | 1 | profile | 1 (Standard) |
| 11 | 1 | flags | 0 |
| 12 | 32 | file salt | |
| 44 | 32 | payload salt | |
| 76 | 4 | chunk size | 65,536 |
| 80 | 2 | stanza count | 1 |
| 82 | 1 | stanza type | 0x01 |
| 83 | 4 | stanza length | 1,745 |
| 87 | 1,568 | ML-KEM-1024 ciphertext | |
| 1,655 | 97 | ephemeral P-384 point | starts `0x04` |
| 1,752 | 80 | wrapped FK | |
| 1,832 | 48 | header MAC | |
| 1,880 | 65,552 | chunk 0 | 46-byte metadata record (`plaintext.bin`: 4 + 16 + 11 + 15) + 65,490 content bytes, + 16-byte tag |
| 67,432 | 4,526 | chunk 1 | last 4,510 content bytes + 16-byte tag (last-chunk flag set) |
| 71,958 | 48 | file tag | |

Total 72,006 bytes = 1,880 + 65,552 + 4,526 + 48. The stream is 46 + 70,000 = 70,046 bytes, in two chunks. `standard_roundtrip.rs::golden_header_layout_matches_format_md` checks these offsets field by field.
