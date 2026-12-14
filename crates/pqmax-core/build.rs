//! Refuses to build pqmax-core (and so pqmax.exe) against the wrong liboqs or C runtime.
//!
//! SLH-DSA-SHAKE-256s is wrong on MSVC without slhdsa-c PR #52 (DECISIONS OI-6). The
//! patched tree is used through a `[patch]` that `scripts/bootstrap.ps1` writes
//! into `.cargo/config.toml`. This script checks, before anything is compiled:
//! 1. the build environment (PROCESSOR_ARCHITECTURE=AMD64 on Windows MSVC);
//! 2. Cargo.lock resolves `oqs` through the patch (no git source);
//! 3. the vendored plat_local.h is the PR #52 post-image (SHA-256).
#![forbid(unsafe_code)]
use sha2::{Digest, Sha256};
use std::path::PathBuf;

const PATCHED_PLAT_LOCAL_H: &str =
    "affe337c8e750a208081ba14d518e63a4ba5c595b5c73d781c0a1261c0eefa8a";
const REMEDY: &str = "Remedy: run `. ./scripts/bootstrap.ps1` from the repository root (it vendors liboqs-rust with PR #52 and writes .cargo/config.toml), then rebuild.";

fn main() {
    println!("cargo:rerun-if-env-changed=PROCESSOR_ARCHITECTURE");
    if std::env::var("TARGET").as_deref() == Ok("x86_64-pc-windows-msvc")
        && !std::env::var("CARGO_CFG_TARGET_FEATURE")
            .unwrap_or_default()
            .split(',')
            .any(|f| f == "crt-static")
    {
        panic!(
            "pqmax build environment: the static C runtime (crt-static) is not enabled, so liboqs (/MT) and Rust/AWS-LC would mix C runtimes (OI-7).
  Remedy: run `. ./scripts/bootstrap.ps1` from the repository root (it writes the rustflags into .cargo/config.toml), then rebuild."
        );
    }
    println!("cargo:rerun-if-env-changed=PQMAX_VENDOR_PATH");
    let target = std::env::var("TARGET").unwrap_or_default();
    if target == "x86_64-pc-windows-msvc"
        && std::env::var("PROCESSOR_ARCHITECTURE").as_deref() != Ok("AMD64")
    {
        panic!("pqmax build environment: PROCESSOR_ARCHITECTURE is not AMD64.\n  {REMEDY}");
    }

    let lock = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap()).join("../../Cargo.lock");
    println!("cargo:rerun-if-changed={}", lock.display());
    let text = std::fs::read_to_string(&lock)
        .unwrap_or_else(|e| panic!("pqmax-core: reading {}: {e}", lock.display()));
    // Line-based, so LF and CRLF checkouts (core.autocrlf) both parse.
    let oqs: Vec<&str> = text
        .split("[[package]]")
        .map(|p| p.lines().map(str::trim_end).collect::<Vec<_>>())
        .find(|lines| lines.contains(&"name = \"oqs\""))
        .unwrap_or_else(|| panic!("pqmax-core: Cargo.lock has no `oqs` package.\n  {REMEDY}"));
    if oqs.iter().any(|l| l.starts_with("source = ")) {
        panic!(
            "pqmax-core: Cargo.lock resolves `oqs` from its git source, not the PR #52 patched tree (the [patch] in .cargo/config.toml is missing).\n  {REMEDY}"
        );
    }

    let vendor = std::env::var("PQMAX_VENDOR_PATH")
        .unwrap_or_else(|_| panic!("pqmax-core: PQMAX_VENDOR_PATH is not set (it comes from .cargo/config.toml).\n  {REMEDY}"));
    let h = PathBuf::from(vendor).join("oqs-sys/liboqs/src/sig/slh_dsa/slh_dsa_c/plat_local.h");
    println!("cargo:rerun-if-changed={}", h.display());
    let bytes = std::fs::read(&h)
        .unwrap_or_else(|e| panic!("pqmax-core: reading {}: {e}\n  {REMEDY}", h.display()));
    let got: String = Sha256::digest(&bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    if got != PATCHED_PLAT_LOCAL_H {
        panic!(
            "pqmax-core: {} has SHA-256 {got}, not the slhdsa-c PR #52 post-image {PATCHED_PLAT_LOCAL_H}.\n  {REMEDY}",
            h.display()
        );
    }
}
