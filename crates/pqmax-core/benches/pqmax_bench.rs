//! SPEC §9.7 benchmarks: 1 GiB encrypt and decrypt per profile (files on disk,
//! through the same `encrypt_file`/`decrypt_file` the CLI uses), key generation per
//! profile, and password-stanza unlock per profile. Every case runs N times, one
//! after another (never in parallel, so each 2 GiB Argon2id derivation runs
//! alone), and reports median, minimum and maximum wall time. Test keys and
//! passphrases are generated here and never leave the bench's temp folder.
//!
//!     cargo bench -j 4 -p pqmax-core --bench pqmax_bench -- [N] [case ...]
//! Cases: keygen, unlock, standard-1g, max-1g (default: all, in that order).
#![forbid(unsafe_code)]

use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use pqmax_core::keys::SecretBundle;
use pqmax_core::max::{
    self, MaxEncryptRequest, MaxIdentity, MaxRecipient, MaxSecret, PasswordFactors, PasswordParams,
};
use pqmax_core::payload::{self, Destination, EncryptRequest, Identity, Metadata, RecipientSpec};
use pqmax_core::{PBKDF2_MIN_ITERATIONS, Profile};

const GIB: u64 = 1 << 30;
const PASS: &[u8] = b"pqmax benchmark passphrase (test data only)";

fn main() {
    // liboqs Classic McEliece-8192128 key generation needs more than 1 MiB of stack.
    std::thread::Builder::new()
        .stack_size(64 << 20)
        .spawn(run)
        .unwrap()
        .join()
        .unwrap();
}

struct Stats {
    runs: Vec<Duration>,
}

impl Stats {
    fn sorted(&self) -> Vec<f64> {
        let mut v: Vec<f64> = self.runs.iter().map(Duration::as_secs_f64).collect();
        v.sort_by(f64::total_cmp);
        v
    }
    fn median(&self) -> f64 {
        let v = self.sorted();
        let n = v.len();
        if n % 2 == 1 {
            v[n / 2]
        } else {
            (v[n / 2 - 1] + v[n / 2]) / 2.0
        }
    }
}

fn time<T>(
    n: usize,
    what: &str,
    mut setup: impl FnMut(usize),
    mut f: impl FnMut(usize) -> T,
) -> Stats {
    let mut runs = Vec::with_capacity(n);
    for i in 0..n {
        setup(i);
        let t = Instant::now();
        let r = f(i);
        let el = t.elapsed();
        drop(r);
        eprintln!("  {what} run {}/{n}: {:.3} s", i + 1, el.as_secs_f64());
        runs.push(el);
    }
    Stats { runs }
}

fn row(case: &str, s: &Stats, bytes: Option<u64>) {
    let v = s.sorted();
    let (min, max, med) = (v[0], v[v.len() - 1], s.median());
    let all: Vec<String> = s
        .runs
        .iter()
        .map(|d| format!("{:.2}", d.as_secs_f64()))
        .collect();
    let rate = |t: f64| bytes.map(|b| format!("{:.1}", b as f64 / t / (1 << 20) as f64));
    println!(
        "BENCH | {case} | n={} | median {med:.3} s | min {min:.3} s | max {max:.3} s | MiB/s median {} (min {}, max {}) | runs [{}]",
        v.len(),
        rate(med).unwrap_or_else(|| "-".into()),
        rate(max).unwrap_or_else(|| "-".into()),
        rate(min).unwrap_or_else(|| "-".into()),
        all.join(", ")
    );
}

/// A 1 GiB file of non-repeating bytes (SplitMix64 stream), written once.
fn big_input(dir: &Path) -> PathBuf {
    let p = dir.join("input-1gib.bin");
    if fs::metadata(&p).map(|m| m.len() == GIB).unwrap_or(false) {
        return p;
    }
    let mut w = BufWriter::with_capacity(1 << 20, File::create(&p).unwrap());
    let mut x = 0x5051_4D41_5842_454Eu64;
    let mut buf = vec![0u8; 1 << 20];
    for _ in 0..1024 {
        for c in buf.chunks_exact_mut(8) {
            x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = x;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            c.copy_from_slice(&(z ^ (z >> 31)).to_le_bytes());
        }
        w.write_all(&buf).unwrap();
    }
    w.flush().unwrap();
    p
}

fn remove(p: &Path) {
    if p.exists() {
        fs::remove_file(p).unwrap();
    }
}

fn run() {
    let args: Vec<String> = std::env::args()
        .skip(1)
        .filter(|a| a != "--bench")
        .collect();
    let n: usize = args.first().and_then(|a| a.parse().ok()).unwrap_or(5);
    let cases: Vec<&str> = args.iter().skip(1).map(String::as_str).collect();
    let want = |c: &str| cases.is_empty() || cases.contains(&c);
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("pqmax-bench");
    fs::create_dir_all(&dir).unwrap();
    println!(
        "BENCH | config | n={n} | pid {} | {} | temp {}",
        std::process::id(),
        pqmax_core::FIPS_CLAIM,
        dir.display()
    );

    if want("keygen") {
        row(
            "keygen Standard (with signing keys)",
            &time(
                n,
                "keygen standard",
                |_| {},
                |_| SecretBundle::generate(Profile::Standard, true).unwrap(),
            ),
            None,
        );
        row(
            "keygen Max (with signing keys)",
            &time(
                n,
                "keygen max",
                |_| {},
                |_| MaxSecret::generate(true).unwrap(),
            ),
            None,
        );
    }

    if want("unlock") {
        // Standard: PBKDF2-HMAC-SHA-384 calibrated here to >= 1 s (+10 %), as keygen and encrypt do.
        let (iters, _) = payload::calibrate_iterations(Duration::from_secs(1)).unwrap();
        let meta = Metadata {
            name: "u.bin".into(),
            size: 16,
            mtime_secs: 0,
            mtime_nanos: 0,
        };
        let mut sfile = Vec::new();
        payload::encrypt_stream(
            &EncryptRequest {
                recipients: vec![RecipientSpec::Passphrase {
                    passphrase: PASS,
                    iterations: iters,
                }],
                signer: None,
                secret_key_file: false,
            },
            &meta,
            &mut &[7u8; 16][..],
            &mut sfile,
        )
        .unwrap();
        row(
            &format!(
                "unlock Standard password stanza (PBKDF2-HMAC-SHA-384, calibrated {iters} iterations)"
            ),
            &time(
                n,
                "unlock standard",
                |_| {},
                |_| {
                    let mut out = Vec::new();
                    payload::decrypt_stream(
                        &mut &sfile[..],
                        sfile.len() as u64,
                        &Identity::Passphrase(PASS),
                        None,
                        false,
                        &mut out,
                    )
                    .unwrap();
                    out
                },
            ),
            None,
        );
        // Max: Argon2id at the floor (2 GiB, t=4, p=4) -> PBKDF2-HMAC-SHA-512 600,000, no key file.
        let mut mfile = Vec::new();
        max::encrypt_stream(
            &MaxEncryptRequest {
                recipients: vec![MaxRecipient::Password {
                    factors: PasswordFactors {
                        passphrase: PASS,
                        keyfile: None,
                        yubikey: None,
                    },
                    params: PasswordParams::FLOOR,
                }],
                signer: None,
                secret_key_file: false,
            },
            &meta,
            &mut &[7u8; 16][..],
            &mut mfile,
        )
        .unwrap();
        row(
            &format!(
                "unlock Max password stanza (Argon2id 2 GiB t=4 p=4 -> PBKDF2-HMAC-SHA-512 {PBKDF2_MIN_ITERATIONS})"
            ),
            &time(
                n,
                "unlock max",
                |_| {},
                |_| {
                    let mut out = Vec::new();
                    max::decrypt_stream(
                        &mut &mfile[..],
                        mfile.len() as u64,
                        &MaxIdentity::Password(PasswordFactors {
                            passphrase: PASS,
                            keyfile: None,
                            yubikey: None,
                        }),
                        None,
                        false,
                        &mut out,
                    )
                    .unwrap();
                    out
                },
            ),
            None,
        );
    }

    if want("standard-1g") || want("max-1g") {
        let input = big_input(&dir);
        let enc = dir.join("bench.pqx");
        let outdir = dir.join("out");
        fs::create_dir_all(&outdir).unwrap();
        let restored = outdir.join("input-1gib.bin");
        if want("standard-1g") {
            let k = SecretBundle::generate(Profile::Standard, false).unwrap();
            let req = EncryptRequest {
                recipients: vec![RecipientSpec::Public(&k.public)],
                signer: None,
                secret_key_file: false,
            };
            row(
                "encrypt 1 GiB Standard (file to file)",
                &time(
                    n,
                    "encrypt standard 1 GiB",
                    |_| remove(&enc),
                    |_| payload::encrypt_file(&input, &enc, &req).unwrap(),
                ),
                Some(GIB),
            );
            row(
                "decrypt 1 GiB Standard (file to file)",
                &time(
                    n,
                    "decrypt standard 1 GiB",
                    |_| remove(&restored),
                    |_| {
                        payload::decrypt_file(
                            &enc,
                            &Destination::Dir(outdir.clone()),
                            &Identity::Secret(&k),
                            None,
                        )
                        .unwrap()
                    },
                ),
                Some(GIB),
            );
            assert_eq!(fs::metadata(&restored).unwrap().len(), GIB);
            remove(&enc);
            remove(&restored);
        }
        if want("max-1g") {
            let k = MaxSecret::generate(false).unwrap();
            let req = MaxEncryptRequest {
                recipients: vec![MaxRecipient::Public(&k.public)],
                signer: None,
                secret_key_file: false,
            };
            row(
                "encrypt 1 GiB Max (file to file)",
                &time(
                    n,
                    "encrypt max 1 GiB",
                    |_| remove(&enc),
                    |_| max::encrypt_file(&input, &enc, &req).unwrap(),
                ),
                Some(GIB),
            );
            row(
                "decrypt 1 GiB Max (file to file)",
                &time(
                    n,
                    "decrypt max 1 GiB",
                    |_| remove(&restored),
                    |_| {
                        max::decrypt_file(
                            &enc,
                            &Destination::Dir(outdir.clone()),
                            &MaxIdentity::Secret(&k),
                            None,
                        )
                        .unwrap()
                    },
                ),
                Some(GIB),
            );
            assert_eq!(fs::metadata(&restored).unwrap().len(), GIB);
            remove(&enc);
            remove(&restored);
        }
    }
}
