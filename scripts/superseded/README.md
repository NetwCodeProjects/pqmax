# Superseded scripts

Kept for the record; not used by the build.

| Script | Superseded by | Since |
|---|---|---|
| `vendor-liboqs-rust.sh` | `scripts/bootstrap.ps1` (the canonical way to vendor liboqs-rust 7f4f8a7 + liboqs 2966c35 and apply slhdsa-c PR #52; it checks the same commit IDs and SHA-256s and also writes `.cargo/config.toml`) | M4 (it was the M1 tool; bootstrap.ps1 replaced it in M2) |
