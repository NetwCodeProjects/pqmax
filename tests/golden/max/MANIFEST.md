# Max v1 golden files

Test data only (SPEC §9.5). The passphrases and key files are test secrets kept inside tests/; never reuse them.
Generated once by `cargo run --release -p pqmax-core --example make_golden_max` (M3-close, after the owner accepted HQC as an uncredited extra layer, msg 274). `max_roundtrip.rs::golden_max_files_decrypt_byte_exactly` decrypts every file byte-exactly and `golden_max_layout_matches_format_md` checks the layout against FORMAT.md §13–§15.

| File | Bytes | SHA-256 | Contents |
|---|---:|---|---|
| `plaintext.bin` | 70000 | `66803ee1d1e43a69f46e56b26189e2b8623fc7afac18d7c0e41ddb6665aa7efe` | expected plaintext (70,000 bytes, two chunks) |
| `public-key.pqx` | 110153 | `4b001645c5c1daed39917e1d3d5f90a45d3275805e52cd4e58da2a2d6cab38b9` | encrypted to recipient.pub (ML-KEM-1024 + FrodoKEM-1344-SHAKE + Classic McEliece-8192128 + HQC-256 + ECDH P-521) |
| `password-keyfile.pqx` | 72176 | `60b93739adfff331ad36f07144b25d2ec647c69c549a4332751a192192d727a1` | encrypted to password-keyfile.passphrase + password-keyfile.keyfile (Argon2id 2 GiB, t=4, p=4 -> PBKDF2-HMAC-SHA-512 600,000 -> key file) |
| `password-generated.pqx` | 72176 | `74258334a48d9881c370b535fe812fb5c03bc8edfaa9ee6d003d1ba7060e5518` | encrypted to the generated 10-word passphrase in password-generated.passphrase alone (no key file; factors 0x00) |
| `signed.pqx` | 144784 | `dd70864c55861592efb7b1fef81277ab4bb97c8bb1dcb5e1ffce91c388c6f209` | encrypted to recipient.pub and signed by the same key pair (ML-DSA-87 + SLH-DSA-SHAKE-256s + ECDSA P-521; needs --signer recipient.pub) |
| `recipient.pub` | 1391083 | `434b8388ffc7f6537a32cc232ca98bae2e5cded601f38c14923b7653d38a38a9` | recipient public bundle with signing keys |
| `recipient.key` | 1475392 | `e0a86670bf6218a18c55a67fa184ff9b0e7ea1176e8c584a25d32c25f303186b` | recipient secret-key file (passphrase recipient.passphrase + key file recipient.keyfile) |
| `recipient.passphrase` | 35 | `352797c59ce933e7c9403f78b90cb468fdf0f60d5a89ef641898386dac281e1c` | test passphrase |
| `recipient.keyfile` | 56 | `e624f9088ea410131f527fad68398bcfd14f884c3f4183e78ef8647be592f80c` | test key file |
| `password-keyfile.passphrase` | 37 | `27bc9f89d800598d89a38f897792a3df44664116ca10a7284dac5bca18634876` | test passphrase for password-keyfile.pqx |
| `password-keyfile.keyfile` | 55 | `797f18cebf0a36069b45a86b5781ca38efbe35c3623a9096c900d2d23d36fb09` | test key file for password-keyfile.pqx |
| `password-generated.passphrase` | 79 | `1d9ba3a03453343f6062f06110f02d8fe0052457204004610f5bc7c1b7407ed1` | generated test passphrase (10 EFF words) for password-generated.pqx |

Fingerprint (SHA3-512 of the public bundle):

- recipient.pub `89795bd5d8b0b9207e146910c6b86312b15fcd24c557ad05e1f2e6cf6c1fbf47773743f89671f847ff7f8a683bae2e32da2477858f95415d4e4754ef8c51fbf7`
