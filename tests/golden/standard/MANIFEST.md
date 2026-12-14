# Standard v1 golden files

Test data only (SPEC §9.5). The passphrases are test secrets kept inside tests/; never reuse them.
Generated once by `cargo run --release -p pqmax-core --example make_golden`; `standard_roundtrip.rs` decrypts every file byte-exactly.

| File | Bytes | SHA-256 | Contents |
|---|---:|---|---|
| `plaintext.bin` | 70000 | `66803ee1d1e43a69f46e56b26189e2b8623fc7afac18d7c0e41ddb6665aa7efe` | expected plaintext (70,000 bytes, two chunks) |
| `public-key.pqx` | 72006 | `9799e26dbd03aab975ddfba071398e073387f5ad797b389bfb0d396256e66248` | encrypted to recipient.pub |
| `password.pqx` | 70377 | `69e011b9a1eb265fd6c6ba7e8bf2ff579f41908bc372d2314776c49806ec70a7` | encrypted to password.passphrase (PBKDF2 600,000) |
| `signed.pqx` | 76809 | `840f455189fd2d72f8bd3ee7d2788663795a108aca02e1c58dce4508976d7b65` | encrypted to recipient.pub, signed by signer.key (needs --signer signer.pub) |
| `recipient.pub` | 1677 | `6568920cc78200479599a7308f71a9c89d26128bd9a8bf62ae95e5f93db39c3a` | recipient public bundle |
| `recipient.key` | 5271 | `153996bdfbcfc3381cd24385837e3986969d79a954a5e4b836a7597b95367838` | recipient secret-key file (passphrase in recipient.passphrase) |
| `recipient.passphrase` | 31 | `ee3aa00f624be4080ffc54561d9ee13a6875f3a568339d13e100f92f74e99630` | test passphrase |
| `signer.pub` | 4366 | `7b2f949141018e7bfe57ca8ae372ba6d5e15869f33dfc126df52e1063808cbab` | signer public bundle (signing) |
| `signer.key` | 8040 | `2d5b88787eff728b444ec6688d962e1f9333fe7a4266da4c63dfe4aa7bff9611` | signer secret-key file (passphrase in signer.passphrase) |
| `signer.passphrase` | 28 | `9898b07a072c79788f03d3f4c436ce68ce960b6277fb2de7237e32b38bcfd010` | test passphrase |
| `password.passphrase` | 33 | `0d4505d4fc0be6108999c4339e2b5d8f8627a9e5e4ac67644394543d093be37b` | test passphrase for password.pqx |

Fingerprints (SHA3-512 of the public bundle):

- recipient.pub `cadf94606fc99ecf153649003160a28803127b0d7631eef6be65e190549c6379bcd6c6dad2dcb5bf32aa6c7e8f5b4167cecae6e43f7bd9331c99c4c05d4f09d4`
- signer.pub `808b1c1836ce46322e9d2b4daaf3a8f6c8b14d77c53cc3c3a392621e2fbad1e05775653b3f69b4b8bdfbf1ea3a8fe14ebcfb59345d2253d698520dbc049924be`
