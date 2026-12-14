# Max v1 golden files: withheld

**No Max golden file exists in this folder. This is deliberate.**

The owner's interim instruction (M3, fact 223c637c) is: "Do not write any Max golden file." Golden files freeze a format: once written, they must keep decrypting byte for byte (SPEC §9.5). The Max format includes HQC-256, and the HQC CVE gate is open (`docs/HQC-CVE-REVIEW.md`; `docs/DECISIONS.md` OI-5):
- CVE-2025-52473 is not confirmed fixed in the pinned liboqs 2966c35;
- the owner has been asked to choose among the options listed in the review, and the Conductor supports option 3.

Until the owner decides:

- the Max layout in FORMAT.md §12–§16 is implemented and tested (`crates/pqmax-core/tests/max_roundtrip.rs`, `max_tamper.rs`) but **not frozen**;
- Max is **not ready to ship**;
- nothing ships with HQC.

## Planned contents (written only after the HQC gate passes)

The set mirrors `tests/golden/standard/` and is generated once by a `make_golden` example:

| File | Contents |
|---|---|
| `plaintext.bin` | expected plaintext (70,000 bytes, two chunks) |
| `public-key.pqx` | encrypted to `recipient.pub` (all four KEMs + ECDH P-521) |
| `password-keyfile.pqx` | encrypted to `password.passphrase` + `password.keyfile` (Argon2id floor) |
| `signed.pqx` | encrypted to `recipient.pub`, signed by `signer.key` (ML-DSA-87 + SLH-DSA-SHAKE-256s + ECDSA P-521) |
| `recipient.pub` / `recipient.key` | Max recipient bundle and secret-key file (test passphrase and test key file) |
| `signer.pub` / `signer.key` | Max signing bundle and secret-key file |
| `*.passphrase`, `*.keyfile` | test secrets (tests/ only) |

The file sizes are set by the layout. `public-key.pqx` will be 38,377 (header) + 65,552 + the last chunk + 64 (file tag) bytes. The public bundles are 1,388,294 / 1,391,083 bytes.

A password-only golden file (passphrase without a key file) is not planned while the generated-passphrase decision is open (FORMAT.md §10 choice 12).
