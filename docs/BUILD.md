# Building pqmax

Requirements: Windows 11 x86-64 and the build tools under [Dependencies](#dependencies).

```powershell
. .\scripts\bootstrap.ps1                       # vendors liboqs + PR #52, writes .cargo/config.toml
cargo build --release -j 4 -p pqmax-cli
cargo test --release -j 4 --workspace -- --test-threads=1
.\scripts\package.ps1                            # dist\: pqmax.exe + its FIPS DLL + SHA-256 sums
```

`bootstrap.ps1` needs network access once, to GitHub, to clone liboqs-rust 7f4f8a7 and liboqs 2966c35. It checks every commit ID and patch hash, refuses any other existing tree, and never deletes. `--test-threads=1` keeps the 2 GiB Argon2id tests from running at the same time.

The repository is about 209 MB (measured, tracked files), of which 194 MB are official test vectors (`tests/vectors/MANIFEST.md`).

## External build paths

Outside the repository, all on E:; `bootstrap.ps1` parameters and defaults:

```text
-VendorPath   E:\tools\liboqs-rust-pr52     liboqs-rust 7f4f8a7 + liboqs 2966c35 + PR #52
-TargetDir    E:\tools\pqmax-target-mt      cargo target dir (static CRT); short paths avoid MAX_PATH
-CargoHome    E:\tools\cargo-home           CARGO_HOME: crates and the RustSec advisory-db
-NasmDir      E:\tools\nasm\nasm-3.02
-LibclangDir  E:\tools\llvm\clang+llvm-23.1.7-x86_64-pc-windows-msvc\bin
```

`bootstrap.ps1` writes `.cargo/config.toml` for the machine; git ignores it. Fuzzing also uses `E:\tools\rustup-nightly` (nightly toolchain) and `E:\tools\pqmax-fuzz*` (corpora, build).

## Dependencies

Two cryptographic libraries do the heavy lifting: AWS-LC FIPS 4.3.0 (through aws-lc-rs) and liboqs 2966c35 with PR #52 (through oqs). `cargo deny check` is clean.

Direct crates, at their `Cargo.lock` versions. All come from crates.io except `oqs`, which resolves to the vendored path tree.

| Crate | Version | Used by | Purpose |
|---|---|---|---|
| aws-lc-rs (`fips`, `alloc`) | 1.20.0 | core, kat | AWS-LC FIPS-branch 4.3.0 (aws-lc-fips-sys 0.14.5): ML-KEM-1024, ML-DSA-87, AES-256-GCM, HKDF, HMAC, PBKDF2, SHA-2/3, ECDH, ECDSA, RNG |
| oqs | 0.11.0 | core, kat (dev) | liboqs 2966c35 (0.16.0 + 11) via liboqs-rust 7f4f8a7, patched with slhdsa-c PR #52: FrodoKEM-1344-SHAKE, Classic McEliece-8192128, HQC-256, SLH-DSA-SHAKE-256s |
| serpent | 0.6.0 | core, kat (dev) | Serpent-256 |
| ctr | 0.10.1 | core, kat (dev) | CTR mode around Serpent |
| chacha20 | 0.10.2 | core, kat (dev) | XChaCha20 |
| chacha20poly1305 | 0.11.0 | core, kat (dev) | XChaCha20-Poly1305 key wrap |
| argon2 | 0.6.0 | core, kat (dev) | Argon2id |
| tiny-keccak (`kmac`) | 2.0.2 | core, kat (dev) | KMAC256 |
| getrandom | 0.4.4 | core | OS randomness (`ProcessPrng`) |
| zeroize | 1.9.2 | core, cli | wiping secrets |
| subtle | 2.6.1 | core | constant-time comparison |
| sha2 | 0.11.3 | core (build), kat (build, dev) | build-script hash checks; test cross-checks |
| clap | 4.6.10 | cli | command line |
| rpassword | 7.5.5 | cli | passphrase prompt without echo |
| serde_json | 1.0.157 | kat | reading ACVP and Wycheproof JSON (tests only) |
| ml-kem | 0.3.8 | kat (dev) | ML-KEM cross-implementation check (tests only) |
| pbkdf2 | 0.13.0 | kat (dev) | PBKDF2 cross-check (tests only) |
| libfuzzer-sys | 0.4.13 | fuzz (separate workspace) | cargo-fuzz harness (never shipped) |

**Data:** the EFF Large Wordlist, embedded unchanged (SHA-256 `addd3553…903e`, CC BY 3.0 US).

**Audit:** `cargo deny check` is clean for licences, bans, sources and advisories (RustSec advisory-db `e38d1f9`); see `deny.toml`.

Build tools (versions measured on the build PC):

```text
rustc / cargo   1.100.1 stable (MSVC); nightly 1.102.0 (a27f10be2) for fuzzing only
MSVC            cl 19.52.37032 (Visual Studio 2026, toolset 14.52)
CMake 4.4.4     Ninja 1.13.2     Go 1.27.4     NASM 3.02     LLVM/libclang 23.1.7
Perl 5.44.0 (Git for Windows)    Git 2.56.1    PowerShell 7.7.1
cargo-fuzz 0.13.2                cargo-deny 0.22.3
```
