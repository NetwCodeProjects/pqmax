//! Fails early, with the remedy, when the Windows build environment is not set up.
//! Without PROCESSOR_ARCHITECTURE, CMake builds AWS-LC without its assembly and the
//! FIPS module fails to link much later with an unhelpful LNK2019.
fn main() {
    println!("cargo:rerun-if-env-changed=PROCESSOR_ARCHITECTURE");
    let target = std::env::var("TARGET").unwrap_or_default();
    if target == "x86_64-pc-windows-msvc"
        && std::env::var("PROCESSOR_ARCHITECTURE").as_deref() != Ok("AMD64")
    {
        panic!(
            "pqmax build environment: PROCESSOR_ARCHITECTURE is not AMD64.\n  Remedy: run `. ./scripts/bootstrap.ps1` from the repository root (it writes .cargo/config.toml), then rebuild."
        );
    }
}
