# pqmax file format, version 1

Byte-exact layout of pqmax files and keys (SPEC §5–§6). §1–§11 cover the **Standard** profile (milestone M2). §12–§16 cover the **Max** profile (milestone M3).

**HQC-256 in Max (owner decision, msg 274):** HQC-256 is an extra key-exchange layer that claims no security credit. CVE-2025-52473 is not confirmed fixed (upstream recheck 2026-12-14) in the pinned liboqs (secret-dependent branches; `docs/HQC-CVE-REVIEW.md`), and no `-O0` patch is applied. The Max layout below is frozen by the golden files in `tests/golden/max/` (M3-close).

Implementation: `crates/pqmax-core` (`format.rs` §2–§4, `keys.rs` §5, `payload.rs` §6–§8, `max.rs` and `pqc.rs` §12–§16). Golden files that must keep decrypting byte-exactly: `tests/golden/standard/` (§11) and `tests/golden/max/` (§13–§15).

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
| 10 | 1 | profile | `1` Standard; `2` Max (header layout in §13); anything else: malformed |
| 11 | 1 | flags | bit 0 (`0x01`) signed; bit 1 (`0x02`) secret-key file (§5.3); other bits must be 0 |
| 12 | 32 | file salt | random; HKDF salt for every public-key stanza KEK (§4.1) |
| 44 | 32 | payload salt | random; HKDF salt for the file keys (§4.4) |
| 76 | 4 | chunk size | `65536` (plaintext bytes per chunk); any other value: malformed |
| 80 | 2 | stanza count | `1..=64` |
| 82 | … | stanzas | `count` stanzas, §3 |
| … | 48 | header MAC | HMAC-SHA-384(header-MAC key, every header byte before this field), §4.5 |

A Max header (profile `2`) has a different layout after offset 12; see §13.

`header_hash` = SHA-512(every header byte from offset 0 up to and including the header MAC). It is the AAD of every chunk and of the signature block, the first input to the file tag, and part of the signed message.

No recipient names or fingerprints appear in the header. A public-key stanza does not say which key it is for. The decrypter finds out by trying it (§4.6).

## 3. Recipient stanzas

Each stanza is `type u8 ‖ length u32 ‖ body`. The length must equal the fixed body length of the type exactly. A different length is malformed even if the extra bytes are zero.

| Type | Profile | Body length | Meaning |
|---:|---|---:|---|
| `0x01` | Standard | 1,745 | public-key stanza, §3.1 |
| `0x02` | Standard | 116 | password stanza, §3.2 |
| `0x11` | Max | 38,146 | public-key stanza, §14.1 (only in a Max header) |
| `0x12` | Max | 169 | password stanza, §14.2 (only in a Max header) |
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

Passphrases for new stanzas and new secret-key files (Standard): typed, at least 20 characters (Unicode scalar values), refused otherwise (exit 10); or generated with `--generate`, 8 words from the EFF Large Wordlist (§10, choice 9).

### 3.4 Max stanzas

See §14. Profiles are never mixed: a Standard stanza type in a Max header is malformed, and so is a Max stanza type in a Standard header.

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
| 10 | 1 | profile: `1` Standard (this layout) or `2` Max (layout §12.1). `pqmax` reads this byte and sends the bundle to the matching parser; the Standard parser refuses `2` (exit 4) |
| 11 | 1 | flags: `0x01` signing keys present; other bits must be 0 |
| 12 | 1,568 | ML-KEM-1024 encapsulation key (aws-lc-rs `kem::ML_KEM_1024`) |
| 1,580 | 97 | ECDH P-384 public key (aws-lc-rs `agreement::ECDH_P384`) |
| 1,677 | 2,592 | ML-DSA-87 public key (aws-lc-rs `signature::ML_DSA_87`), only if signing |
| 4,269 | 97 | ECDSA P-384 public key (aws-lc-rs `ECDSA_P384_SHA384_FIXED_SIGNING`), only if signing |

Total length: exactly 1,677 bytes, or 4,366 bytes with signing keys. Both EC points must start with `0x04`. `pqmax` refuses a `.pub` file over 2 MiB before reading it, whatever its profile (§10, choice 18). The library's Standard-only reader `payload::read_public_key_file` refuses one over 64 KiB.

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

Plaintext stream = metadata record ‖ file contents. Max also appends Padmé padding.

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
| 4 | malformed / unsupported / truncated / refused usage | `malformed input: magic: not a pqmax file`; `unsupported: profile mixing: …`; `unsupported: a Max --password recipient: in Max a typed passphrase is accepted only together with --keyfile …` |
| 5 | KDF parameters | `password stanza refused: stanza 0: iterations 1 below the floor 600000` |
| 6 | key | `key: no recipient stanza opens with the supplied key or passphrase` |
| 7 | integrity | `header: …`, `chunk 1: authentication failed …`, `file tag: …`, `metadata: …` |
| 8 | signature | `signature: verification failed (ML-DSA-87 ok, ECDSA P-384 FAILED)`; Max: `(ML-DSA-87 ok, SLH-DSA-SHAKE-256s FAILED, ECDSA P-521 ok)` |
| 9 | output exists | `output exists: …` (never overwritten) |
| 10 | passphrase | `passphrase: at least 20 characters are required` |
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

## 9. Max profile

Max uses format version 1 with profile code `2`; §12–§16 give its byte layout. The Standard parser still refuses profile `2` (exit 4), and the Max parser refuses profile `1` (exit 4). `pqmax` reads the profile byte (offset 10 of every file and key) and sends the input to the matching parser.

## 10. Open choices and their reasons

1. **Signer identification (`--signer`).** The signature block holds only the signer's fingerprint (SPEC §6.6), so the verifying public key must come from the user. `pqmax decrypt` therefore takes `--signer <pub>`. This flag is an addition to SPEC §7. Embedding the signer's public key would add about 2.7 KB and would not make the signer any more trustworthy.
2. **Chunk count from file length.** There is no stored count; the last-chunk flag and the file tag make truncation and extension detectable. This follows age/STREAM.
3. **Iteration ceiling 2^26.** It is about 33× the calibrated count on this PC. That leaves room for faster PCs and higher targets, while bounding hostile work to about 39 s per stanza (estimated).
4. **Exact stanza lengths.** A length field that must equal the type's fixed length gives no room for hidden bytes and no ambiguity in parsing.
5. **Nonce 0 for key wraps and the signature block.** Each key is single-use (SPEC §6.2 step 5, §6.6).
6. **Metadata fields fixed and ordered.** Unknown fields are refused (SPEC §6.5), so a future field needs a new format version, not a silent skip.
7. **At most 4 password stanzas per file** (Director, 2026-12-14). Decrypting with a passphrase tries every password stanza. Without a limit, a hostile file with 64 stanzas at the ceiling could demand about 40 min (estimated). With the limit the worst case is 4 × the ceiling, about 2.6 min (estimated). Rejected alternatives: a cap on total iterations across stanzas (couples stanzas calibrated on different machines and is harder to explain), and documentation only (leaves the 40-min case). Four passphrases per file is ample for one user. The 64-stanza total, the 600,000 floor and the 2^26 per-stanza ceiling are unchanged.
8. **Temporary-file name.** The name starts with a dot and the file is deleted on close. The Windows HIDDEN attribute is not used, because attributes belong to the file and the committed hard link would inherit it.
9. **Generated passphrases (M3-close).**
   - **Wordlist.** The EFF Large Wordlist is downloaded once from eff.org (owner approval, msg 275) and embedded with `include_str!` in `pqmax-core/src/wordlist.rs`. Its SHA-256 (`addd3553…903e`) is pinned in `tests/vectors/MANIFEST.md` and checked by a test. The crates.io package `eff-wordlist` was not adopted (AGPL-3.0, pulls in `rand`). Attribution: Electronic Frontier Foundation, https://www.eff.org/dice, CC BY 3.0 US.
   - **Sampling.** Each word is uniform over the 7,776 entries. A 16-bit draw `v < 62,208` gives index `v mod 7,776`, with no modulo bias; larger draws are discarded. Standard draws from the AWS-LC generator, Max from the two-source mix (§16.4).
   - **Lengths.** Standard uses 8 words (≈ 103 bits) and Max 10 words (≈ 129 bits), each the default and the minimum; the maximum is 64. `pqmax passphrase [--profile standard|max] [--words N]` prints one.
   - **Shown once.** In `keygen` and `encrypt --password`, a generated passphrase is shown once on the interactive terminal and never written to a file, a log or redirected output. If standard output is not a terminal, pqmax refuses (exit 4) instead of generating one.
10. **FIPS module as a DLL.** On Windows, aws-lc-fips-sys builds the FIPS module as `aws_lc_fips_0_14_5_crypto.dll`. `scripts/package.ps1` ships it next to `pqmax.exe` with SHA-256 sums.
11. **Max: Argon2id ceilings (M3).** m ≤ 4,194,304 KiB (4 GiB), t ≤ 16, p = 4 exactly. The SPEC sets floors only. On this 16 GB PC one derivation at the floor peaks at 2,054 MiB working set (measured). A 4 GiB ceiling leaves room for a stronger setting while keeping a hostile file within RAM. Together, the two ceilings allow about 8× the floor's Argon2id work per stanza (2× the memory × 4× the passes). With 4 password stanzas and the PBKDF2 ceiling, a hostile file can cost the passphrase holder about 6 min (estimated; the arithmetic is in §16.3). Fixed p = 4 matches the SPEC's lane count and removes a parameter an attacker could vary. The parser checks all of these before any allocation (§14.2).
12. **Max passphrases (SPEC §3; M3-close, A17).** SPEC §3 asks for a generated passphrase of 10 or more words in Max, unless a key file is also used. pqmax applies it this way:
   - **No key file:** a Max password recipient or Max keygen always gets a generated 10-word passphrase, shown once on the terminal (choice 9). pqmax never prompts for one and refuses a typed one, even one made of 10 EFF words (exit 4, with operation, cause and remedy).
   - **With `--keyfile`:** a typed passphrase of at least 20 characters is accepted, or `--generate` gives 10 words.
   - **Decryption** accepts any entered passphrase, because checking it is the key derivation itself.
   - **Format:** the factors byte records whether a key file was used (`0x00` or `0x01`). This replaces M3's blanket key-file requirement (A14), which waited for the wordlist.
13. **Max: YubiKey factor.** The YubiKey is behind a challenge-response trait. The only implementation is a test double (HMAC-SHA-1 with a fixed secret, the response format of a YubiKey HMAC-SHA1 slot), marked "untested on hardware". `pqmax` refuses `--yubikey` (exit 4). The factors byte records bit 1, and the tests cover it through the double.
14. **Max: RNG.** The SPEC names BCryptGenRandom. pqmax reaches the OS generator through `getrandom` 0.4.4, which calls `ProcessPrng` (bcryptprimitives.dll), the primitive behind BCryptGenRandom on Windows 10 and 11. A direct BCryptGenRandom call needs unsafe code, which the pqmax crates forbid. This is a documented departure from the SPEC's wording, not from its intent (§16.4).
15. **Max: chunk nonces.** XChaCha20 takes `file_nonce (16) ‖ u64be(i)`; Serpent-CTR takes the IV `u64be(i) ‖ 0^8`, so each chunk counts its 4,096 blocks from that IV; AES-256-GCM takes the Standard chunk nonce (§6.2). Each of the three keys is used for one file only, so a nonce depends only on the chunk index. The XChaCha20 file nonce is random anyway, as the SPEC asks.
16. **Max: KMAC parameterisation.** The SPEC fixes KMAC256 with key = IKM and data = salt ‖ info. That is not SP 800-56C Rev. 2 §4.1 Option 3 (key = salt). It is an extra, non-credited layer XORed with HKDF-SHA-512, and the HKDF term alone carries the SP 800-56C structure (§14.3).
17. **Max: one C runtime (OI-7).** liboqs hard-codes `/MT`. pqmax builds everything with the static C runtime (`+crt-static`; AWS-LC with `CMAKE_MSVC_RUNTIME_LIBRARY=MultiThreaded`), so pqmax.exe and the FIPS DLL import no C runtime DLL. The milestone plan preferred `/MD`, which would have meant editing liboqs's CMake, beyond the PR #52 patch scope. `docs/DECISIONS.md` OI-7 has the details and the tests.
18. **Max: key sizes.** A Max public key is 1.39 MB, because Classic McEliece-8192128's public key is 1,357,824 bytes. The public-key file limit is 2 MiB, and the Max secret-key file limit is 8 MiB.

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

## 12. Max keys

Max algorithms besides those in §1, none implemented by pqmax:
- From aws-lc-rs: SHA3-512, HKDF-SHA-512, HMAC-SHA-512, PBKDF2-HMAC-SHA-512, ECDH and ECDSA on P-521 (SHA-512, fixed 132-byte signatures).
- From liboqs (2966c35 + slhdsa-c PR #52): FrodoKEM-1344-SHAKE, Classic McEliece-8192128, HQC-256 (liboqs `HQC-5`) and SLH-DSA-SHAKE-256s (pure, empty context).
- From RustCrypto: XChaCha20, XChaCha20-Poly1305, Serpent-256 in CTR mode, Argon2id (v1.3).
- From tiny-keccak: KMAC256.

P-521 points are uncompressed SEC1 (133 bytes), and P-521 private scalars are 66-byte big-endian. The Max-only algorithms claim no FIPS credit.

### 12.1 Public bundle (`.pub`, Max)

| Offset | Length | Field |
|---:|---:|---|
| 0 | 8 | `"PQMAXPUB"` |
| 8 | 2 | bundle version `1` |
| 10 | 1 | profile `2` |
| 11 | 1 | flags: bit 0 = signing keys present; other bits 0 |
| 12 | 1,568 | ML-KEM-1024 encapsulation key |
| 1,580 | 21,520 | FrodoKEM-1344-SHAKE public key |
| 23,100 | 1,357,824 | Classic McEliece-8192128 public key |
| 1,380,924 | 7,237 | HQC-256 public key |
| 1,388,161 | 133 | ECDH P-521 public key |
| 1,388,294 | 2,592 | ML-DSA-87 public key (signing only) |
| 1,390,886 | 64 | SLH-DSA-SHAKE-256s public key (signing only) |
| 1,390,950 | 133 | ECDSA P-521 public key (signing only) |

Total length: 1,388,294 bytes, or 1,391,083 with signing keys. Any other length is malformed.

### 12.2 Fingerprint

`fingerprint` = SHA3-512(the whole canonical public bundle), 64 bytes. It is shown as hex and as a short form, as in Standard (§5.2).

### 12.3 Secret bundle and secret-key file (Max)

```
"PQMAXSEC" ‖ u16 1 ‖ u32 public_len ‖ public bundle (§12.1)
  ‖ ML-KEM-1024 dk (3,168) ‖ FrodoKEM sk (43,088) ‖ McEliece sk (14,120) ‖ HQC sk (7,333) ‖ ECDH P-521 d (66)
  [‖ ML-DSA-87 seed (32) ‖ SLH-DSA sk (128) ‖ ECDSA P-521 d (66)]      // signing only
```

That is 1,459,098 bytes with signing keys. On load, every secret is checked against its public key:
- ML-KEM: the ek is embedded in the dk.
- FrodoKEM, McEliece and HQC: an encapsulate/decapsulate round trip.
- ECDH: the public point is recomputed.
- ML-DSA: the key is regenerated from the seed.
- SLH-DSA: PK = the last 64 bytes of SK (FIPS 205 §9.1).
- ECDSA: the key pair is checked.

A mismatch is malformed (exit 4).

The secret-key file is a Max file (§13–§15) with flag `0x02` and exactly one password stanza (§14.2) at the Argon2id floor: a typed passphrase with the key-file factor, or a generated passphrase with or without it (choice 12). Its content is the secret bundle under the name `pqmax-secret-key`. It is never decrypted to disk.

## 13. Max header

```
header ‖ chunk_0 ‖ … ‖ chunk_{n-1} ‖ file_tag (64) ‖ [signature_block (34,631) if flag 0x01]
```

| Offset | Length | Field | Value / rule |
|---:|---:|---|---|
| 0 | 8 | magic | as §2 |
| 8 | 2 | format version | `1` |
| 10 | 1 | profile | `2` |
| 11 | 1 | flags | as §2 |
| 12 | 32 | file salt | random; HKDF/KMAC salt for every public-key stanza KEK |
| 44 | 32 | payload salt | random; HKDF salt for the file keys (§15.1) |
| 76 | 16 | file nonce | random; XChaCha20 nonce prefix (§15.2) |
| 92 | 4 | chunk size | `65536` |
| 96 | 2 | stanza count | `1..=64`, of which at most 4 are password stanzas |
| 98 | … | stanzas | §14 |
| … | 64 | header HMAC | HMAC-SHA-512(k_hmac, every header byte before this field) |
| … | 64 | header KMAC | KMAC256(k_kmac, the same bytes, L = 512, S = `"pqmax v1 header"`) |

Both MACs cover the same bytes, and both are checked in constant time (SP 800-185 §4.3, §3.5 for S).

`header_hash` (128 bytes) = SHA-512(header) ‖ SHA3-512(header), where the header runs from offset 0 through the KMAC. It is the AAD of every chunk and of the signature block, it is the first input to the file tag, and it is part of the signed message.

With one public-key stanza the header is 98 + 5 + 38,146 + 128 = **38,377** bytes. With one password stanza it is 98 + 5 + 169 + 128 = **400** bytes.

## 14. Max stanzas

### 14.1 Public-key stanza (type 0x11, 38,146 bytes)

| Body offset | Length | Field |
|---:|---:|---|
| 0 | 1,568 | ML-KEM-1024 ciphertext |
| 1,568 | 21,696 | FrodoKEM-1344-SHAKE ciphertext |
| 23,264 | 208 | Classic McEliece-8192128 ciphertext |
| 23,472 | 14,421 | HQC-256 ciphertext |
| 37,893 | 133 | ephemeral ECDH P-521 public key (fresh per stanza) |
| 38,026 | 24 | XChaCha20-Poly1305 nonce (random) |
| 38,050 | 96 | `wrapped` FK (§14.4) |

The sender encapsulates to each of the four KEMs in the recipient's bundle and runs ECDH with a fresh P-521 key. ML-KEM key checks follow FIPS 203 §7.2 and §7.3. The liboqs KEMs refuse a key of the wrong length. Every KEM in liboqs returns a 32-byte secret.

### 14.2 Password stanza (type 0x12, 169 bytes)

| Body offset | Length | Field | Bounds (checked by the parser before any allocation or derivation; exit 5) |
|---:|---:|---|---|
| 0 | 32 | salt (random) | SP 800-132 §5.1: at least 128 bits |
| 32 | 4 | Argon2id memory `m` in KiB | 2,097,152 ≤ m ≤ 4,194,304 (SPEC floor 2 GiB; ceiling choice 11) |
| 36 | 4 | Argon2id passes `t` | 4 ≤ t ≤ 16 |
| 40 | 4 | Argon2id lanes `p` | exactly 4 |
| 44 | 4 | PBKDF2-HMAC-SHA-512 iterations | 600,000 ≤ n ≤ 2^26 (as §3.3) |
| 48 | 1 | factors | bit 0 key file, bit 1 YubiKey; other bits: malformed (exit 4) |
| 49 | 24 | XChaCha20-Poly1305 nonce (random) | |
| 73 | 96 | `wrapped` FK (§14.4) | |

The stanza records which factors were used, never their values. Measured parser refusal times are in `evidence/m3/test-results.txt` (`TAMPER-MAX | stored …`).

Password key `PK` (64 bytes):

```
A   = Argon2id(passphrase, salt, m, t, p, version 0x13, 64 bytes)
P   = PBKDF2-HMAC-SHA-512(password = A, salt, n, 64 bytes)            // SP 800-132 §5.3
IKM = P ‖ [HMAC-SHA-512(key = salt, key-file bytes)] ‖ [YubiKey response to challenge = salt]
info = "pqmax v1 max password" ‖ factors ‖ u32 m ‖ u32 t ‖ u32 p ‖ u32 n
PK  = KDF(salt, IKM, info)                                            // §14.3
```

The bracketed parts are present only when the factor bit is set. A decrypter whose factors differ from the stanza's skips the stanza without deriving.

### 14.3 KDF: HKDF-SHA-512 XOR KMAC256

```
KDF(salt, IKM, info) = HKDF-SHA-512(salt, IKM, info, 64) XOR KMAC256(K = IKM, X = salt ‖ info, L = 512, S = "pqmax v1 kek")
```

- HKDF-SHA-512 is the two-step extract-then-expand derivation of SP 800-56C Rev. 2 §5.1, with the salt as the extraction salt.
- KMAC256 is defined in SP 800-185 §4.3, with S as the customization string (§3.5).
- The KMAC parameterisation is SPEC §6.2's and differs from SP 800-56C §4.1 Option 3 (choice 16).
- That the XOR keeps the output as strong as the stronger term if one hash family fails is a design assumption of the SPEC: pqmax does not prove it and claims no credit for it, or for the KMAC term (THREAT_MODEL.md). The XOR claims no FIPS credit.

Public-key KEK:

```
IKM  = ss_mlkem (32) ‖ ss_frodo (32) ‖ ss_mceliece (32) ‖ ss_hqc (32) ‖ ss_ecdh (66)
info = "pqmax v1 max" ‖ SHA-512(ct_mlkem ‖ ct_frodo ‖ ct_mceliece ‖ ct_hqc ‖ eph_pub) ‖ fingerprint(R)
KEK  = KDF(file salt, IKM, info)
```

ML-KEM-1024's secret, the CNSA-approved one, comes first, following the hybrid form `Z′ = Z ‖ T` of SP 800-56C Rev. 2 §2. The order of the others is fixed. Binding every ciphertext and the recipient fingerprint into `info` ties the KEK to this stanza and this recipient.

### 14.4 FK and the double wrap

`FK` is 64 random bytes (§16.4), and `KEK` (or `PK`) is 64 bytes:

```
inner   = AES-256-GCM(key = KEK[0..32], nonce 0, AAD empty, FK)                    // 80 bytes
wrapped = XChaCha20-Poly1305(key = KEK[32..64], nonce = stanza nonce, AAD empty, inner)   // 96 bytes
```

Each KEK is single-use, so nonce 0 is safe for the inner AES-GCM. The outer nonce is random anyway. A stanza opens only if both tags verify.

## 15. Max payload

### 15.1 File keys

These are HKDF-SHA-512 with salt = payload salt, IKM = FK and one `info` label per purpose (SP 800-56C Rev. 2 §5.3: several expansions from one extraction):

| Key | Length | info |
|---|---:|---|
| k_hmac | 64 | `"pqmax v1 max header-mac hmac-sha-512"` |
| k_kmac | 64 | `"pqmax v1 max header-mac kmac256"` |
| k_aes | 32 | `"pqmax v1 max payload aes-256-gcm"` |
| k_serpent | 32 | `"pqmax v1 max payload serpent-256"` |
| k_xchacha | 32 | `"pqmax v1 max payload xchacha20"` |
| k_tag | 64 | `"pqmax v1 max file-tag kmac256"` |
| k_sig | 32 | `"pqmax v1 max signature-block"` |

### 15.2 Chunks

The plaintext stream is the metadata record (§6.1) ‖ content ‖ Padmé padding (§15.3). It is cut into 65,536-byte chunks, the last of them 1..65,536 bytes. Chunk `i` is encrypted as follows:

```
c1 = XChaCha20(k_xchacha, nonce = file nonce (16) ‖ u64be(i), plaintext chunk)
c2 = Serpent-256-CTR(k_serpent, IV = u64be(i) ‖ 0^8 (128-bit big-endian counter), c1)
out_i = AES-256-GCM(k_aes, nonce = chunk_nonce(i, last) (§6.2), AAD = header_hash (128), c2) ‖ 16-byte tag
```

- Serpent-256 is keyed through `Serpent::new_from_slice` (a 32-byte key) and placed in CTR mode through `InnerIvInit`. The `KeyIvInit` path would take a 16-byte key and is not used; a test checks that it refuses 32 bytes.
- A full chunk is 65,552 bytes on disk. The chunk count comes from the file length, as in §6.2.

### 15.3 Padmé padding

The stream length `L` = metadata length + content size, padded to `padme(L)` with **zero** bytes:

```
padme(L) = L                                   if L < 2
E = ⌊log2 L⌋;  S = ⌊log2 E⌋ + 1;  mask = 2^(E−S) − 1;  padme(L) = (L + mask) & ~mask
```

This is Padmé from Nikitin et al., "Reducing Metadata Leakage from Encrypted Files and Communication with PURBs", PETS 2019 §4. The overhead is at most 12 %; the measured worst case was 5.81 % over 2,006 lengths. The decrypter checks three things, each refused with `metadata: …` (exit 7):
- the decrypted stream length equals `padme(metadata length + size)`;
- every padding byte is zero;
- the content length equals `size`.

### 15.4 File tag

```
file_tag = KMAC256(k_tag, header_hash ‖ out_0 ‖ … ‖ out_{n-1}, L = 512, S = "pqmax v1 file")    // 64 bytes
```

The tag is checked in constant time before any output is committed.

### 15.5 Signature block (flag 0x01, 34,631 bytes)

```
message = "pqmax v1 sig" ‖ header_hash (128) ‖ file_tag (64)
plain   = signer fingerprint (64) ‖ ML-DSA-87 sig (4,627) ‖ SLH-DSA-SHAKE-256s sig (29,792) ‖ ECDSA P-521 sig (132, r ‖ s fixed)
block   = AES-256-GCM(k_sig, nonce 0, AAD = header_hash, plain) ‖ tag                    // 34,615 + 16
```

- ML-DSA-87 is used pure with the empty context (FIPS 204 §5.2, §5.3). SLH-DSA-SHAKE-256s is used pure with the empty context (FIPS 205 §10.2, §10.3).
- The SLH-DSA signature must be exactly 29,792 bytes (FIPS 205 §11, Table 2) before liboqs sees it (the length gate; see `docs/HQC-CVE-REVIEW.md` for GHSA-4v62-6gqr-8xw7).
- **All three signatures must verify.** The error names each verdict, for example `signature: verification failed (ML-DSA-87 ok, SLH-DSA-SHAKE-256s FAILED, ECDSA P-521 ok)` (exit 8).
- The signer's public key comes from `--signer`, as in Standard (§10, choice 1).

## 16. Max operations

### 16.1 Decryption order

The order is as in §7, with these differences:
- step 2 also checks the Argon2id bounds and the factor bits;
- step 6 verifies both header MACs;
- step 7 runs AES-GCM, then Serpent-CTR, then XChaCha20 per chunk;
- after the file tag, the Padmé checks of §15.3 run;
- step 9 requires all three signatures.

### 16.2 CLI

- `pqmax keygen [--profile max] [--sign | --no-sign] [--keyfile <file>] [--generate]` writes the `.pub` and `.key` files. Without `--profile`, `--sign` or `--no-sign`, it asks on the console; with no console it uses Max and no signing keys. Without `--keyfile` the passphrase is generated (choice 12). With no option at all the files go into `.\keys`. Key detection reads keys only; it changes no byte format.
- `pqmax encrypt` takes the profile from the recipients' keys, from `--profile`, or Standard if neither applies. `--password` adds a passphrase recipient; `--keyfile` makes it a passphrase + key-file stanza; `--generate` asks for a generated passphrase (Standard 8 words, Max 10). `--sign-keyfile` opens a Max signing key that has one.
- `pqmax decrypt` takes the profile from the file. `--keyfile` is the key-file factor of `-i <key>` or of `--password`, when the key or stanza has one.
- `pqmax passphrase [--profile standard|max] [--words N]` prints a generated passphrase (choice 9).
- `inspect` and `fingerprint` read both profiles.

Refusals:
- profile mixing in any form (exit 4);
- a typed Max passphrase without `--keyfile` (exit 4, choice 12);
- a generated passphrase when standard output is not a terminal (exit 4, choice 9);
- `--yubikey` (exit 4, choice 13);
- a typed passphrase under 20 characters, or `--words` outside the profile's range (exit 10).

### 16.3 Work bounds

One Max password-stanza derivation at the floor took 6.38 s, 2,054 MiB (measured, F2 fb1ba29, evidence/m4/test-results.txt:63). A hostile file can demand at most 4 stanzas × (Argon2id at m = 4 GiB, t = 16, plus PBKDF2 at 2^26). That is estimated at about 6 min: 4 × (6.38 s × 2 for the memory × 4 for the passes ≈ 51 s, plus about 39 s of PBKDF2 at 2^26 scaled from M2's measured 0.35 s at 600,000) ≈ 4 × 90 s ≈ 360 s (estimated), at up to 4 GiB of memory per derivation, one derivation at a time. Every refusal happens before any allocation. The former 6.91 s figure is superseded and unsourced: no tracked evidence line holds it (DECISIONS.md, "M4 records").

### 16.4 Randomness

Every Max random value comes from this generator: FK, salts, file nonce, stanza nonces and the signing seed. Output block `j` (64 bytes) is:

```
block_j = SHA-512("pqmax v1 rng" ‖ u32be(j) ‖ 64 bytes from AWS-LC's DRBG ‖ 64 bytes from the OS generator)
```

The OS generator is `getrandom::fill`, which calls `ProcessPrng` on Windows (choice 14). The output is unpredictable as long as either source is. A test checks that the output depends on both sources and on the counter, and that it matches the formula.

