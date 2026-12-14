//! Replays a fuzz corpus through `pqmax_core::fuzz::decrypt` and reports how many
//! inputs decrypted, how many were refused, and the password-KDF counter (must be
//! 0: the decrypt target never runs Argon2id or PBKDF2). Test tool only.
//!
//!     cargo run --release -p pqmax-core --features fuzzing --example fuzz_replay -- <dir>...
#![forbid(unsafe_code)]

use pqmax_core::fuzz::{self, DecryptOutcome};

fn main() {
    // liboqs McEliece decapsulation runs here as in the fuzz target (64 MiB stack there too).
    std::thread::Builder::new()
        .stack_size(64 << 20)
        .spawn(run)
        .unwrap()
        .join()
        .unwrap();
}

fn run() {
    let (mut ok, mut refused) = (0u64, 0u64);
    for dir in std::env::args().skip(1) {
        let mut entries: Vec<_> = std::fs::read_dir(&dir)
            .unwrap_or_else(|e| panic!("{dir}: {e}"))
            .map(|e| e.unwrap().path())
            .collect();
        entries.sort();
        for p in entries {
            let data = std::fs::read(&p).unwrap();
            match fuzz::decrypt(&data) {
                DecryptOutcome::Decrypted => ok += 1,
                DecryptOutcome::Refused => refused += 1,
            }
        }
    }
    println!(
        "fuzz_replay decrypt: {} inputs, {ok} decrypted, {refused} refused, password-KDF calls {}",
        ok + refused,
        fuzz::password_kdf_calls()
    );
}
