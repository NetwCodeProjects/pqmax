//! CLI tests for `pqmax` (SPEC §7, §9). They run the built binary.
//! Test keys and passphrases come from tests/golden/standard (test data only).
//! Output lines start with `CLI` and are copied into evidence/m2.
#![forbid(unsafe_code)]

use std::fs;
use std::io::{BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use pqmax_core::payload::{self, EncryptRequest, Metadata, RecipientSpec};

const EXE: &str = env!("CARGO_BIN_EXE_pqmax");
/// Windows exit status of a console process ended by Ctrl+C (STATUS_CONTROL_C_EXIT).
const STATUS_CONTROL_C_EXIT: i32 = 0xC000_013Au32 as i32;

fn golden() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/golden/standard")
}

fn g(name: &str) -> String {
    golden().join(name).display().to_string()
}

fn scratch(name: &str) -> PathBuf {
    let mut r = [0u8; 6];
    pqmax_core::random_fill(&mut r).unwrap();
    let d =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("cli-{name}-{}", pqmax_core::hex(&r)));
    fs::create_dir_all(&d).unwrap();
    d
}

fn entries(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

fn run(args: &[&str], env: &[(&str, &str)]) -> Output {
    let mut c = Command::new(EXE);
    c.args(args).env_remove("NO_COLOR").env_remove("COLUMNS");
    for (k, v) in env {
        c.env(k, v);
    }
    c.output().unwrap()
}

/// Runs pqmax in `dir`, with standard input not a console (as in scripts).
fn run_in(dir: &Path, args: &[&str]) -> Output {
    Command::new(EXE)
        .args(args)
        .current_dir(dir)
        .env_remove("NO_COLOR")
        .env_remove("COLUMNS")
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

fn code(o: &Output) -> i32 {
    o.status.code().unwrap()
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

/// Asserts the exit code and the three-part error message (operation, cause, remedy).
fn expect_fail(o: &Output, want: i32, op: &str, what: &str) {
    let err = text(&o.stderr);
    assert_eq!(code(o), want, "{what}: exit code; stderr:\n{err}");
    assert!(
        err.contains(&format!("pqmax: {op} failed")),
        "{what}: names the operation:\n{err}"
    );
    assert!(
        err.contains("  cause   ") && err.contains("  remedy  "),
        "{what}: cause and remedy:\n{err}"
    );
    assert!(!err.contains('\x1b'), "{what}: no colour when redirected");
    // The cause is wrapped to 60 columns with a 10-space hanging indent; log it whole.
    let joined = err.replace("\n          ", " ");
    println!(
        "CLI | {what} | exit {want} | {}",
        joined.lines().nth(1).unwrap_or("").trim()
    );
}

#[test]
fn help_version_and_usage_errors() {
    let o = run(&["--help"], &[]);
    assert_eq!(code(&o), 0);
    let h = text(&o.stdout);
    for c in [
        "keygen",
        "passphrase",
        "encrypt",
        "decrypt",
        "inspect",
        "fingerprint",
        "--no-color",
    ] {
        assert!(h.contains(c), "help lists {c}");
    }
    assert_eq!(code(&run(&["--version"], &[])), 0);
    let o = run(&["decrypt"], &[]);
    assert_eq!(code(&o), 2, "usage error");
    let o = run(&["decrypt", "-i", "k", "--password", "f"], &[]);
    assert_eq!(code(&o), 2, "-i and --password conflict");
    println!("CLI | --help, --version exit 0; usage errors exit 2 | ok");
}

/// Owner, 2026-12-15: `pqmax keygen` defaults to max and no signing; `encrypt` without -o
/// writes redacted.pqx (then redacted-2.pqx, ...) and never names the output after the input.
#[test]
fn simple_flow_defaults() {
    let d = scratch("flow");
    // keygen with no --profile and no console takes Max: Max refuses a typed passphrase
    // without a key file, which Standard would accept. Cheap proof of the default, no keys made.
    let pass = d.join("pass.txt");
    fs::write(&pass, "a passphrase that is long enough\n").unwrap();
    let o = run_in(&d, &["keygen", "--passphrase-file", pass.to_str().unwrap()]);
    expect_fail(&o, 4, "keygen", "keygen defaults to max");
    assert!(text(&o.stderr).contains("Max"), "{}", text(&o.stderr));
    assert!(!d.join("pqmax.pub").exists() && !d.join("pqmax.key").exists());
    // --sign and --no-sign cannot both be given.
    assert_eq!(code(&run_in(&d, &["keygen", "--sign", "--no-sign"])), 2);

    // encrypt without -o: redacted.pqx, then redacted-2.pqx; the input name appears nowhere.
    let src = d.join("secret-plans.txt");
    fs::write(&src, b"the redacted name hides this file's name\n").unwrap();
    for want in ["redacted.pqx", "redacted-2.pqx"] {
        let o = run_in(
            &d,
            &["encrypt", "-r", &g("recipient.pub"), "secret-plans.txt"],
        );
        assert_eq!(code(&o), 0, "{}", text(&o.stderr));
        assert!(
            text(&o.stdout).contains(want),
            "prints {want}:\n{}",
            text(&o.stdout)
        );
        assert!(d.join(want).exists(), "{want} written");
    }
    let names = entries(&d);
    assert_eq!(
        names,
        [
            "pass.txt",
            "redacted-2.pqx",
            "redacted.pqx",
            "secret-plans.txt"
        ],
        "nothing else written, nothing overwritten"
    );
    // The redacted file decrypts and restores the original name in a fresh folder.
    let out = d.join("out");
    fs::create_dir(&out).unwrap();
    let o = run_in(
        &d,
        &[
            "decrypt",
            "-i",
            &g("recipient.key"),
            "--passphrase-file",
            &g("recipient.passphrase"),
            "redacted-2.pqx",
            "-o",
            out.to_str().unwrap(),
        ],
    );
    assert_eq!(code(&o), 0, "{}", text(&o.stderr));
    assert_eq!(
        fs::read(out.join("secret-plans.txt")).unwrap(),
        fs::read(&src).unwrap()
    );
    // Help names the arguments plainly.
    let h = text(&run(&["decrypt", "--help"], &[]).stdout);
    assert!(
        h.contains("<ENCRYPTED FILE>") && h.contains("<KEY FILE>"),
        "{h}"
    );
    let h = text(&run(&["encrypt", "--help"], &[]).stdout);
    assert!(
        h.contains("<FILE>") && h.contains("<PUBLIC KEY>") && h.contains("redacted.pqx"),
        "{h}"
    );
    println!("CLI | keygen defaults to max; encrypt writes redacted.pqx, redacted-2.pqx | ok");
}

/// Owner, 2026-12-15: keys with signing keys default to pqmax-with-sig.*, keys
/// without them to pqmax.*; -o still names them. Progress lines appear only on a
/// console, so redirected output stays as before.
#[test]
fn signing_keys_default_to_pqmax_with_sig() {
    let d = scratch("signname");
    let pass = d.join("pass.txt");
    fs::write(&pass, "a passphrase that is long enough\n").unwrap();
    let p = pass.to_str().unwrap();
    let o = run_in(
        &d,
        &[
            "keygen",
            "--profile",
            "standard",
            "--sign",
            "--passphrase-file",
            p,
        ],
    );
    assert_eq!(code(&o), 0, "{}", text(&o.stderr));
    assert!(
        text(&o.stdout).contains("pqmax-with-sig.pub"),
        "{}",
        text(&o.stdout)
    );
    let o = run_in(
        &d,
        &[
            "keygen",
            "--profile",
            "standard",
            "--no-sign",
            "--passphrase-file",
            p,
        ],
    );
    assert_eq!(code(&o), 0, "{}", text(&o.stderr));
    assert_eq!(
        entries(&d),
        [
            "pass.txt",
            "pqmax-with-sig.key",
            "pqmax-with-sig.pub",
            "pqmax.key",
            "pqmax.pub"
        ]
    );
    assert!(
        !text(&o.stderr).contains("Generating"),
        "no progress lines when redirected:\n{}",
        text(&o.stderr)
    );
    // The signing key signs and its public key verifies, by the new names.
    let src = d.join("doc.txt");
    fs::write(&src, b"signed by the -with-sig key\n").unwrap();
    let o = run_in(
        &d,
        &[
            "encrypt",
            "-r",
            "pqmax.pub",
            "--sign",
            "pqmax-with-sig.key",
            "--sign-passphrase-file",
            p,
            "doc.txt",
        ],
    );
    assert_eq!(code(&o), 0, "{}", text(&o.stderr));
    let out = d.join("out");
    fs::create_dir(&out).unwrap();
    let o = run_in(
        &d,
        &[
            "decrypt",
            "-i",
            "pqmax.key",
            "--passphrase-file",
            p,
            "--signer",
            "pqmax-with-sig.pub",
            "redacted.pqx",
            "-o",
            out.to_str().unwrap(),
        ],
    );
    assert_eq!(code(&o), 0, "{}", text(&o.stderr));
    assert!(text(&o.stdout).contains("verified"), "{}", text(&o.stdout));
    println!("CLI | keygen --sign writes pqmax-with-sig.*; --no-sign writes pqmax.* | ok");
}

/// Key detection in .\keys (docs/plans/key-detection.md), as scripts see it: no
/// console, so nothing is asked, a single key is used and printed, several keys
/// are refused, and nothing is ever signed without --sign.
#[test]
fn keys_folder_detection_without_a_console() {
    let d = scratch("detect");
    let pass = d.join("pass.txt");
    fs::write(&pass, "a passphrase that is long enough\n").unwrap();
    let p = pass.to_str().unwrap();
    fs::write(d.join("report.pdf"), b"detected keys round trip\n").unwrap();
    let flat = |b: &[u8]| {
        text(b)
            .replace("\n          ", " ")
            .replace("\n            ", " ")
    };
    let keygen = |base: &str, sign: bool| {
        let s = if sign { "--sign" } else { "--no-sign" };
        let o = run_in(
            &d,
            &[
                "keygen",
                "--profile",
                "standard",
                s,
                "--passphrase-file",
                p,
                "-o",
                base,
            ],
        );
        assert_eq!(code(&o), 0, "keygen {base}: {}", text(&o.stderr));
    };

    // No keys folder, and a key lying next to the file: not used.
    keygen("pqmax", false);
    let o = run_in(&d, &["encrypt", "report.pdf"]);
    expect_fail(
        &o,
        4,
        "encrypt",
        "encrypt, no .\\keys (a .pub beside the file is ignored)",
    );
    assert!(flat(&o.stderr).contains("no public key found in .\\keys"));
    fs::create_dir(d.join("keys")).unwrap();
    fs::rename(d.join("pqmax.pub"), d.join("keys").join("pqmax.pub")).unwrap();

    // One public key: used and printed; the output is redacted.pqx.
    let o = run_in(&d, &["encrypt", "report.pdf"]);
    assert_eq!(code(&o), 0, "{}", text(&o.stderr));
    let out = flat(&o.stdout);
    assert!(
        text(&o.stdout).contains("public key  keys\\pqmax.pub\n            standard, "),
        "{out}"
    );
    // The details line keeps the whole short fingerprint (8 groups) on one line.
    let details = text(&o.stdout)
        .lines()
        .find(|l| l.starts_with("            standard, "))
        .map(str::to_owned)
        .unwrap_or_default();
    assert_eq!(
        details.rsplit(", ").next().unwrap().split(' ').count(),
        8,
        "{details}"
    );
    assert!(out.contains("signed      no"), "{out}");

    // Decrypt: no secret key in .\keys yet (it lies beside the file): refused.
    let o = run_in(
        &d,
        &[
            "decrypt",
            "--passphrase-file",
            p,
            "redacted.pqx",
            "-o",
            "out",
        ],
    );
    expect_fail(&o, 4, "decrypt", "decrypt, no secret key in .\\keys");
    assert!(flat(&o.stderr).contains("no secret key found in .\\keys"));
    fs::rename(d.join("pqmax.key"), d.join("keys").join("pqmax.key")).unwrap();

    // One secret key: used and printed. A Max-profile file in .\keys is not a
    // candidate for a Standard file, and an unreadable .pub is skipped with a note.
    let mut fake_max = b"PQMAX-xx\x00\x00".to_vec();
    fake_max.extend_from_slice(&[2u8; 32]);
    fs::write(d.join("keys").join("other-max.key"), &fake_max).unwrap();
    fs::write(d.join("keys").join("junk.pub"), b"not a key").unwrap();
    fs::create_dir(d.join("out")).unwrap();
    let o = run_in(
        &d,
        &[
            "decrypt",
            "--passphrase-file",
            p,
            "redacted.pqx",
            "-o",
            "out",
        ],
    );
    assert_eq!(code(&o), 0, "{}", text(&o.stderr));
    assert!(
        flat(&o.stdout).contains("key         keys\\pqmax.key"),
        "{}",
        text(&o.stdout)
    );
    assert!(
        flat(&o.stderr).contains("note        skipped keys\\junk.pub"),
        "{}",
        text(&o.stderr)
    );
    assert_eq!(
        fs::read(d.join("out").join("report.pdf")).unwrap(),
        b"detected keys round trip\n"
    );
    fs::remove_file(d.join("keys").join("junk.pub")).unwrap();

    // A signing key in .\keys: without a console encrypt does not ask and does not sign.
    keygen("keys/pqmax-with-sig", true);
    let o = run_in(&d, &["encrypt", "-r", "keys/pqmax.pub", "report.pdf"]);
    assert_eq!(code(&o), 0, "{}", text(&o.stderr));
    assert!(
        flat(&o.stdout).contains("signed      no"),
        "{}",
        text(&o.stdout)
    );

    // Two public keys and two Standard secret keys: refused without a console.
    let o = run_in(&d, &["encrypt", "report.pdf"]);
    expect_fail(&o, 4, "encrypt", "encrypt, several public keys in .\\keys");
    assert!(flat(&o.stderr).contains("several public keys in .\\keys"));
    let o = run_in(
        &d,
        &[
            "decrypt",
            "--passphrase-file",
            p,
            "redacted.pqx",
            "-o",
            "out",
        ],
    );
    expect_fail(&o, 4, "decrypt", "decrypt, several secret keys in .\\keys");
    assert!(flat(&o.stderr).contains("several secret keys in .\\keys"));

    // A signed file: the signer is found among the signing public keys in .\keys.
    let o = run_in(
        &d,
        &[
            "encrypt",
            "-r",
            "keys/pqmax.pub",
            "--sign",
            "keys/pqmax-with-sig.key",
            "--sign-passphrase-file",
            p,
            "report.pdf",
            "-o",
            "signed.pqx",
        ],
    );
    assert_eq!(code(&o), 0, "{}", text(&o.stderr));
    keygen("keys/zz-other-signer", true);
    fs::create_dir(d.join("out2")).unwrap();
    let o = run_in(
        &d,
        &[
            "decrypt",
            "-i",
            "keys/pqmax.key",
            "--passphrase-file",
            p,
            "signed.pqx",
            "-o",
            "out2",
        ],
    );
    assert_eq!(code(&o), 0, "{}", text(&o.stderr));
    let out = flat(&o.stdout);
    assert!(out.contains("signature   verified"), "{out}");
    assert!(
        out.contains("signed by   keys\\pqmax-with-sig.pub"),
        "{out}"
    );

    // The signer's public key is not in .\keys: refused, nothing written.
    fs::rename(
        d.join("keys").join("pqmax-with-sig.pub"),
        d.join("pqmax-with-sig.pub"),
    )
    .unwrap();
    fs::create_dir(d.join("out3")).unwrap();
    let o = run_in(
        &d,
        &[
            "decrypt",
            "-i",
            "keys/pqmax.key",
            "--passphrase-file",
            p,
            "signed.pqx",
            "-o",
            "out3",
        ],
    );
    expect_fail(
        &o,
        8,
        "decrypt",
        "decrypt signed file, signer not in .\\keys",
    );
    assert!(
        flat(&o.stderr).contains("not by the supplied signer key"),
        "{}",
        text(&o.stderr)
    );
    assert!(flat(&o.stderr).contains("in .\\keys, or name it with --signer"));
    assert!(entries(&d.join("out3")).is_empty());
    // --signer still names the key explicitly.
    let o = run_in(
        &d,
        &[
            "decrypt",
            "-i",
            "keys/pqmax.key",
            "--passphrase-file",
            p,
            "--signer",
            "pqmax-with-sig.pub",
            "signed.pqx",
            "-o",
            "out3",
        ],
    );
    assert_eq!(code(&o), 0, "{}", text(&o.stderr));
    assert!(
        !flat(&o.stdout).contains("signed by"),
        "explicit --signer: no detection line"
    );
    // Short names e and d; a wrong passphrase names the key (exit 6).
    let bad = d.join("bad.txt");
    fs::write(&bad, "this is not the right passphrase\n").unwrap();
    let o = run_in(
        &d,
        &["e", "-r", "keys/pqmax.pub", "report.pdf", "-o", "short.pqx"],
    );
    assert_eq!(code(&o), 0, "{}", text(&o.stderr));
    fs::create_dir(d.join("out4")).unwrap();
    let o = run_in(
        &d,
        &[
            "d",
            "-i",
            "keys/pqmax.key",
            "--passphrase-file",
            bad.to_str().unwrap(),
            "short.pqx",
            "-o",
            "out4",
        ],
    );
    expect_fail(&o, 6, "decrypt", "decrypt, wrong passphrase for the key");
    assert!(
        flat(&o.stderr).contains("wrong passphrase for keys/pqmax.key"),
        "{}",
        text(&o.stderr)
    );
    let o = run_in(
        &d,
        &[
            "D",
            "-i",
            "keys/pqmax.key",
            "--passphrase-file",
            p,
            "short.pqx",
            "-o",
            "out4",
        ],
    );
    assert_eq!(code(&o), 0, "{}", text(&o.stderr));
    println!(
        "CLI | keys folder detection (no console) | one key used and printed; none or several refused; beside-the-file keys ignored; signer found in .\\keys | ok"
    );
}

#[test]
fn golden_files_decrypt_through_the_cli() {
    let want = fs::read(golden().join("plaintext.bin")).unwrap();
    let d = scratch("golden");
    // -i <secret-key file>
    let out = d.join("pk.bin");
    let o = run(
        &[
            "decrypt",
            "-i",
            &g("recipient.key"),
            "--passphrase-file",
            &g("recipient.passphrase"),
            "-o",
            out.to_str().unwrap(),
            &g("public-key.pqx"),
        ],
        &[],
    );
    assert_eq!(code(&o), 0, "{}", text(&o.stderr));
    assert_eq!(fs::read(&out).unwrap(), want);
    // --password, restoring the stored name in an output folder
    let dir = d.join("pw");
    fs::create_dir(&dir).unwrap();
    let o = run(
        &[
            "decrypt",
            "--password",
            "--passphrase-file",
            &g("password.passphrase"),
            "-o",
            dir.to_str().unwrap(),
            &g("password.pqx"),
        ],
        &[],
    );
    assert_eq!(code(&o), 0, "{}", text(&o.stderr));
    assert_eq!(entries(&dir), ["plaintext.bin"]);
    assert_eq!(fs::read(dir.join("plaintext.bin")).unwrap(), want);
    // signed, with --signer
    let out = d.join("signed.bin");
    let o = run(
        &[
            "decrypt",
            "-i",
            &g("recipient.key"),
            "--passphrase-file",
            &g("recipient.passphrase"),
            "--signer",
            &g("signer.pub"),
            "-o",
            out.to_str().unwrap(),
            &g("signed.pqx"),
        ],
        &[],
    );
    assert_eq!(code(&o), 0, "{}", text(&o.stderr));
    assert!(
        text(&o.stdout).contains("verified (ML-DSA-87 + ECDSA P-384)"),
        "{}",
        text(&o.stdout)
    );
    assert_eq!(fs::read(&out).unwrap(), want);
    // signed without --signer: refused, nothing written
    let out2 = d.join("signed2.bin");
    let o = run(
        &[
            "decrypt",
            "-i",
            &g("recipient.key"),
            "--passphrase-file",
            &g("recipient.passphrase"),
            "-o",
            out2.to_str().unwrap(),
            &g("signed.pqx"),
        ],
        &[],
    );
    expect_fail(&o, 8, "decrypt", "signed file without --signer");
    assert!(!out2.exists());
    // never overwrite
    let o = run(
        &[
            "decrypt",
            "-i",
            &g("recipient.key"),
            "--passphrase-file",
            &g("recipient.passphrase"),
            "-o",
            d.join("pk.bin").to_str().unwrap(),
            &g("public-key.pqx"),
        ],
        &[],
    );
    expect_fail(&o, 9, "decrypt", "existing output file");
    assert_eq!(
        fs::read(d.join("pk.bin")).unwrap(),
        want,
        "existing file untouched"
    );
    println!(
        "CLI | golden public-key (-i), password, signed (--signer) decrypt byte-exactly; missing --signer and existing output refused | ok"
    );
}

#[test]
fn keygen_encrypt_decrypt_roundtrip() {
    let d = scratch("rt");
    let pass = d.join("pass.txt");
    fs::write(&pass, "cli round trip passphrase 0001\n").unwrap();
    let base = d.join("alice");
    let o = run(
        &[
            "keygen",
            "--profile",
            "standard",
            "--sign",
            "-o",
            base.to_str().unwrap(),
            "--passphrase-file",
            pass.to_str().unwrap(),
        ],
        &[],
    );
    assert_eq!(code(&o), 0, "{}", text(&o.stderr));
    let out = text(&o.stdout);
    assert!(out.contains("fingerprint") && out.contains("iterations"));
    // keygen refuses to overwrite
    let o = run(
        &[
            "keygen",
            "--profile",
            "standard",
            "-o",
            base.to_str().unwrap(),
            "--passphrase-file",
            pass.to_str().unwrap(),
        ],
        &[],
    );
    expect_fail(&o, 9, "keygen", "keygen over existing keys");

    let src = d.join("doc.txt");
    fs::write(&src, b"hello from the CLI round trip\n".repeat(5000)).unwrap();
    let enc = d.join("doc.pqx");
    let o = run(
        &[
            "encrypt",
            "-r",
            &format!("{}.pub", base.display()),
            "-r",
            &g("recipient.pub"),
            "--password",
            "--passphrase-file",
            pass.to_str().unwrap(),
            "--sign",
            &format!("{}.key", base.display()),
            "--sign-passphrase-file",
            pass.to_str().unwrap(),
            "-o",
            enc.to_str().unwrap(),
            src.to_str().unwrap(),
        ],
        &[],
    );
    assert_eq!(code(&o), 0, "{}", text(&o.stderr));
    let out = d.join("out");
    fs::create_dir(&out).unwrap();
    let alice_pub = format!("{}.pub", base.display());
    for (who, args) in [
        (
            "alice -i",
            vec![
                "-i",
                &format!("{}.key", base.display()),
                "--passphrase-file",
                pass.to_str().unwrap(),
            ],
        ),
        (
            "golden recipient -i",
            vec![
                "-i",
                &g("recipient.key"),
                "--passphrase-file",
                &g("recipient.passphrase"),
            ],
        ),
        (
            "passphrase",
            vec!["--password", "--passphrase-file", pass.to_str().unwrap()],
        ),
    ]
    .iter()
    .map(|(w, a)| (*w, a.iter().map(|s| s.to_string()).collect::<Vec<_>>()))
    {
        let o_path = out.join(format!("{}.txt", who.replace(' ', "-")));
        let mut a: Vec<String> = vec!["decrypt".into()];
        a.extend(args);
        a.extend([
            "--signer".into(),
            alice_pub.clone(),
            "-o".into(),
            o_path.display().to_string(),
            enc.display().to_string(),
        ]);
        let a: Vec<&str> = a.iter().map(String::as_str).collect();
        let o = run(&a, &[]);
        assert_eq!(code(&o), 0, "{who}: {}", text(&o.stderr));
        assert_eq!(fs::read(&o_path).unwrap(), fs::read(&src).unwrap(), "{who}");
    }
    // inspect never decrypts and needs no key
    let o = run(&["inspect", enc.to_str().unwrap()], &[]);
    assert_eq!(code(&o), 0);
    let s = text(&o.stdout);
    assert!(
        s.contains("stanzas     3") && s.contains("signed      yes"),
        "{s}"
    );
    assert!(!s.contains("hello"));
    let o = run(&["inspect", "--json", enc.to_str().unwrap()], &[]);
    assert!(text(&o.stdout).contains("\"signed\": true"));
    let o = run(&["fingerprint", &alice_pub], &[]);
    assert_eq!(code(&o), 0);
    println!(
        "CLI | keygen --sign, encrypt to 2 keys + passphrase + --sign, decrypt by each, inspect, fingerprint | ok"
    );
}

#[test]
fn max_only_factors_and_profiles_refused() {
    let d = scratch("max");
    let src = d.join("a.txt");
    fs::write(&src, b"x").unwrap();
    let out = d.join("a.pqx");
    let r = g("recipient.pub");
    let o = run(
        &[
            "encrypt",
            "-r",
            &r,
            "--keyfile",
            src.to_str().unwrap(),
            "-o",
            out.to_str().unwrap(),
            src.to_str().unwrap(),
        ],
        &[],
    );
    expect_fail(&o, 4, "encrypt", "--keyfile (Max, M3)");
    let o = run(
        &[
            "encrypt",
            "-r",
            &r,
            "--yubikey",
            "-o",
            out.to_str().unwrap(),
            src.to_str().unwrap(),
        ],
        &[],
    );
    expect_fail(&o, 4, "encrypt", "--yubikey (Max, M3)");
    let o = run(
        &[
            "keygen",
            "--profile",
            "max",
            "-o",
            d.join("m").to_str().unwrap(),
        ],
        &[],
    );
    expect_fail(&o, 4, "keygen", "keygen --profile max (M3)");
    // A Max public key (profile byte 2) must not be mixed into a Standard file.
    let mut maxpub = fs::read(golden().join("recipient.pub")).unwrap();
    maxpub[10] = 2;
    let mp = d.join("max.pub");
    fs::write(&mp, &maxpub).unwrap();
    let o = run(
        &[
            "encrypt",
            "-r",
            &r,
            "-r",
            mp.to_str().unwrap(),
            "-o",
            out.to_str().unwrap(),
            src.to_str().unwrap(),
        ],
        &[],
    );
    expect_fail(&o, 4, "encrypt", "Standard and Max keys mixed");
    // A Max file (profile byte 2) is refused by decrypt and inspect.
    let mut maxfile = fs::read(golden().join("public-key.pqx")).unwrap();
    maxfile[10] = 2;
    let mf = d.join("max.pqx");
    fs::write(&mf, &maxfile).unwrap();
    let o = run(&["inspect", mf.to_str().unwrap()], &[]);
    expect_fail(&o, 4, "inspect", "Max file inspected");
    assert!(!out.exists());
    // The wordlist arrived (owner, msg 275): passphrase now succeeds with 8 words.
    let o = run(&["passphrase"], &[]);
    assert_eq!(code(&o), 0, "passphrase: {}", text(&o.stderr));
    assert_eq!(text(&o.stdout).split_whitespace().count(), 8);
}

#[test]
fn exit_codes_by_failure_class() {
    let d = scratch("codes");
    let k = [
        "-i",
        &g("recipient.key") as &str,
        "--passphrase-file",
        &g("recipient.passphrase") as &str,
    ];
    let dec = |file: &Path, extra: &[&str]| {
        let out = d.join("out.bin");
        let mut a: Vec<&str> = vec!["decrypt"];
        a.extend_from_slice(&k);
        a.extend_from_slice(extra);
        let o_s = out.display().to_string();
        let f_s = file.display().to_string();
        let mut a: Vec<String> = a.iter().map(|s| s.to_string()).collect();
        a.extend(["-o".into(), o_s, f_s]);
        let a: Vec<&str> = a.iter().map(String::as_str).collect();
        let o = run(&a, &[]);
        assert!(!out.exists(), "no output after a failure");
        assert!(
            entries(&d).iter().all(|e| !e.starts_with(".pqmax-tmp-")),
            "no temp file"
        );
        o
    };
    let golden_pk = fs::read(golden().join("public-key.pqx")).unwrap();
    let put = |name: &str, b: &[u8]| {
        let p = d.join(name);
        fs::write(&p, b).unwrap();
        p
    };
    expect_fail(
        &dec(&d.join("missing.pqx"), &[]),
        3,
        "decrypt",
        "missing input (Io)",
    );
    expect_fail(
        &dec(&put("junk.pqx", b"not a pqmax file at all"), &[]),
        4,
        "decrypt",
        "not a pqmax file (Malformed)",
    );
    let mut it = fs::read(golden().join("password.pqx")).unwrap();
    it[119..123].copy_from_slice(&1u32.to_be_bytes());
    let p = put("iters.pqx", &it);
    let o = run(
        &[
            "decrypt",
            "--password",
            "--passphrase-file",
            &g("password.passphrase"),
            "-o",
            d.join("x.bin").to_str().unwrap(),
            p.to_str().unwrap(),
        ],
        &[],
    );
    expect_fail(&o, 5, "decrypt", "iterations below the floor (KdfParams)");
    let o = run(
        &[
            "decrypt",
            "--password",
            "--passphrase-file",
            &g("recipient.passphrase"),
            "-o",
            d.join("x.bin").to_str().unwrap(),
            &g("password.pqx"),
        ],
        &[],
    );
    expect_fail(&o, 6, "decrypt", "wrong passphrase (NoKey)");
    let mut t = golden_pk.clone();
    let n = t.len();
    t[n - 100] ^= 1;
    expect_fail(
        &dec(&put("chunk.pqx", &t), &[]),
        7,
        "decrypt",
        "modified chunk (integrity)",
    );
    let mut t = golden_pk.clone();
    t[n - 1] ^= 1;
    expect_fail(
        &dec(&put("tag.pqx", &t), &[]),
        7,
        "decrypt",
        "modified file tag (integrity)",
    );
    let mut s = fs::read(golden().join("signed.pqx")).unwrap();
    let sn = s.len();
    s[sn - 1] ^= 1;
    expect_fail(
        &dec(&put("sig.pqx", &s), &["--signer", &g("signer.pub")]),
        8,
        "decrypt",
        "modified signature block (Signature)",
    );
    let short = d.join("short.txt");
    fs::write(&short, "too short").unwrap();
    let o = run(
        &[
            "encrypt",
            "--password",
            "--passphrase-file",
            short.to_str().unwrap(),
            "-o",
            d.join("s.pqx").to_str().unwrap(),
            short.to_str().unwrap(),
        ],
        &[],
    );
    expect_fail(&o, 10, "encrypt", "passphrase under 20 characters");
    assert!(!d.join("s.pqx").exists());
    let o = run(
        &[
            "decrypt",
            "-i",
            &g("recipient.key"),
            "--passphrase-file",
            &g("signer.passphrase"),
            "-o",
            d.join("y.bin").to_str().unwrap(),
            &g("public-key.pqx"),
        ],
        &[],
    );
    expect_fail(&o, 6, "decrypt", "wrong passphrase for the secret-key file");
    // The secret-key file itself is never decrypted to disk.
    let o = run(
        &[
            "decrypt",
            "--password",
            "--passphrase-file",
            &g("recipient.passphrase"),
            "-o",
            d.join("z.bin").to_str().unwrap(),
            &g("recipient.key"),
        ],
        &[],
    );
    expect_fail(&o, 4, "decrypt", "secret-key file given as input");
    assert!(!d.join("z.bin").exists());
}

#[test]
fn colour_rules_and_column_width() {
    // Redirected output never has colour; NO_COLOR and --no-color are accepted.
    for env in [vec![], vec![("NO_COLOR", "1")]] {
        for extra in [vec![], vec!["--no-color"]] {
            let mut a = extra.clone();
            a.extend(["inspect", "does-not-exist.pqx"]);
            let o = run(&a, &env);
            assert_eq!(code(&o), 3);
            assert!(!o.stderr.contains(&0x1b) && !o.stdout.contains(&0x1b));
        }
    }
    // COLUMNS controls help wrapping (captured at 120 and 60 columns in evidence/m2).
    for w in [120usize, 60] {
        let o = run(&["encrypt", "--help"], &[("COLUMNS", &w.to_string())]);
        let longest = text(&o.stdout)
            .lines()
            .map(|l| l.chars().count())
            .max()
            .unwrap();
        assert!(
            longest <= w,
            "help wraps at {w} columns (longest {longest})"
        );
        println!("CLI | encrypt --help at COLUMNS={w} | longest line {longest} | ok");
    }
}

/// M4: normal and error output fit in 60 columns. The only longer lines allowed
/// hold one word that cannot fit (a 128-hex fingerprint or a long path), and
/// redirected help wraps at 60 columns.
#[test]
fn normal_and_error_output_fit_60_columns() {
    let d = scratch("width");
    let checks: Vec<(&str, Vec<String>)> = vec![
        ("help (redirected)", vec!["--help".into()]),
        (
            "encrypt --help (redirected)",
            vec!["encrypt".into(), "--help".into()],
        ),
        (
            "inspect public-key",
            vec!["inspect".into(), g("public-key.pqx")],
        ),
        ("inspect signed", vec!["inspect".into(), g("signed.pqx")]),
        ("fingerprint", vec!["fingerprint".into(), g("signer.pub")]),
        (
            "decrypt signed",
            vec![
                "decrypt".into(),
                "-i".into(),
                g("recipient.key"),
                "--passphrase-file".into(),
                g("recipient.passphrase"),
                "--signer".into(),
                g("signer.pub"),
                "-o".into(),
                d.join("s.bin").display().to_string(),
                g("signed.pqx"),
            ],
        ),
        (
            "error: --yubikey",
            vec![
                "encrypt".into(),
                "-r".into(),
                g("recipient.pub"),
                "--yubikey".into(),
                "-o".into(),
                "x.pqx".into(),
                "x".into(),
            ],
        ),
        (
            "error: signed without --signer",
            vec![
                "decrypt".into(),
                "-i".into(),
                g("recipient.key"),
                "--passphrase-file".into(),
                g("recipient.passphrase"),
                "-o".into(),
                d.join("t.bin").display().to_string(),
                g("signed.pqx"),
            ],
        ),
    ];
    for (what, args) in checks {
        let a: Vec<&str> = args.iter().map(String::as_str).collect();
        let o = run(&a, &[]);
        let all = format!("{}{}", text(&o.stdout), text(&o.stderr));
        let mut longest = 0;
        for l in all.lines() {
            let n = l.chars().count();
            longest = longest.max(n);
            if n > 60 {
                let unbreakable = l.split_whitespace().any(|w| w.chars().count() > 47);
                assert!(unbreakable, "{what}: line of {n} columns: {l:?}");
            }
        }
        println!(
            "CLI | width | {what} | exit {} | longest line {longest} | ok",
            code(&o)
        );
    }
}

/// Writes a large encrypted file to the golden recipient (test key) for the interruption tests.
fn big_encrypted(dir: &Path, size: u64) -> PathBuf {
    struct Gen(u64, u64);
    impl Read for Gen {
        fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
            let n = (b.len() as u64).min(self.1 - self.0) as usize;
            for (i, x) in b[..n].iter_mut().enumerate() {
                *x = ((self.0 + i as u64) % 251) as u8;
            }
            self.0 += n as u64;
            Ok(n)
        }
    }
    let rpub = payload::read_public_key_file(&golden().join("recipient.pub")).unwrap();
    let req = EncryptRequest {
        recipients: vec![RecipientSpec::Public(&rpub)],
        signer: None,
        secret_key_file: false,
    };
    let meta = Metadata {
        name: "big.bin".into(),
        size,
        mtime_secs: 1_765_000_000,
        mtime_nanos: 0,
    };
    let path = dir.join("big.pqx");
    let mut w = BufWriter::with_capacity(1 << 20, fs::File::create(&path).unwrap());
    payload::encrypt_stream(&req, &meta, &mut Gen(0, size), &mut w).unwrap();
    w.flush().unwrap();
    path
}

/// Ctrl+C (a real CTRL_C_EVENT) and a hard kill (TerminateProcess) during a
/// 1 GiB decrypt: neither leaves an output file or a temp file.
#[test]
fn ctrl_c_and_kill_during_large_decrypt_leave_nothing() {
    let d = scratch("interrupt");
    let big = big_encrypted(&d, 1 << 30);
    let out = d.join("out");
    fs::create_dir(&out).unwrap();
    let args = [
        "decrypt",
        "-i",
        &g("recipient.key"),
        "--passphrase-file",
        &g("recipient.passphrase"),
        "-o",
        out.to_str().unwrap(),
        big.to_str().unwrap(),
    ];

    // 1. Ctrl+C, sent by the helper inside a console of its own.
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let helper = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/ctrl_c.ps1");
    let t0 = Instant::now();
    let o = Command::new("pwsh")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            helper.to_str().unwrap(),
            "-Exe",
            EXE,
            "-Watch",
            out.to_str().unwrap(),
            "-PqArgs",
        ])
        .arg(args.join("|"))
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let report = text(&o.stdout);
    assert!(
        o.status.success(),
        "helper failed: {report}\n{}",
        text(&o.stderr)
    );
    assert!(
        report.contains("temp_seen=True"),
        "temp file appeared during decrypt: {report}"
    );
    assert!(report.contains("ctrl_c_sent=True"), "{report}");
    assert!(
        report.contains(&format!("exit={STATUS_CONTROL_C_EXIT}")),
        "pqmax ended by Ctrl+C (0xC000013A), not by finishing: {report}"
    );
    assert_eq!(
        entries(&out),
        Vec::<String>::new(),
        "Ctrl+C left files behind"
    );
    println!(
        "CLI | Ctrl+C during a 1 GiB decrypt | {} | output folder empty: no output, no temp file | {:.1} s",
        report.trim(),
        t0.elapsed().as_secs_f64()
    );

    // 2. Hard kill (TerminateProcess), the same as Task Manager "End task".
    let mut child = Command::new(EXE)
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(120);
    let mut seen = false;
    while Instant::now() < deadline && child.try_wait().unwrap().is_none() {
        if entries(&out).iter().any(|e| e.starts_with(".pqmax-tmp-")) {
            seen = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(seen, "temp file appeared before the kill");
    std::thread::sleep(Duration::from_millis(300));
    child.kill().unwrap();
    let st = child.wait().unwrap();
    assert_eq!(st.code(), Some(1), "TerminateProcess exit code");
    assert_eq!(
        entries(&out),
        Vec::<String>::new(),
        "kill left files behind"
    );
    println!(
        "CLI | hard kill (TerminateProcess) during a 1 GiB decrypt | temp seen, killed, output folder empty | ok"
    );
    fs::remove_file(&big).unwrap();
}
