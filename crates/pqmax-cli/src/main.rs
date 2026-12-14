//! `pqmax`: post-quantum file encryption (SPEC §7). Standard profile in this build.
#![forbid(unsafe_code)]

use std::fs;
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use clap::{CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum};
use pqmax_core::keys::{SecretBundle, fingerprint_hex, fingerprint_short};
use pqmax_core::payload::{self, Destination, EncryptRequest, Identity, RecipientSpec};
use pqmax_core::{Error, MIN_PASSPHRASE_CHARS, Profile};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "pqmax",
    version,
    about = "Post-quantum file encryption. This build implements the Standard profile (ML-KEM-1024 + ECDH P-384, AES-256-GCM).",
    after_help = "Passphrases are read from the console without echo. --passphrase-file reads one from a file (for automation and tests); never pass a passphrase as an argument."
)]
struct Cli {
    /// Disable colour (also honoured: NO_COLOR).
    #[arg(long, global = true)]
    no_color: bool,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Clone, Copy, ValueEnum)]
enum ProfileArg {
    Standard,
    Max,
}

#[derive(Subcommand)]
enum Cmd {
    /// Make a key pair: <out>.pub and <out>.key (the secret key, encrypted to a passphrase).
    Keygen {
        #[arg(long, value_enum)]
        profile: ProfileArg,
        /// Also make signing keys (ML-DSA-87 + ECDSA P-384).
        #[arg(long)]
        sign: bool,
        /// Base name of the two output files.
        #[arg(short = 'o', long, default_value = "pqmax")]
        out: PathBuf,
        /// Read the new passphrase from this file instead of the console.
        #[arg(long, value_name = "FILE")]
        passphrase_file: Option<PathBuf>,
    },
    /// Generate a diceware passphrase from the EFF large wordlist.
    Passphrase {
        /// Number of words (Standard default 8).
        #[arg(long)]
        words: Option<u32>,
    },
    /// Encrypt a file to public keys and/or a passphrase.
    Encrypt {
        /// Recipient public key (.pub). Repeat for several recipients.
        #[arg(short = 'r', long = "recipient", value_name = "PUB")]
        recipients: Vec<PathBuf>,
        /// Also encrypt to a passphrase (prompted, at least 20 characters).
        #[arg(long)]
        password: bool,
        /// Max-profile key-file factor (milestone M3).
        #[arg(long, value_name = "FILE")]
        keyfile: Option<PathBuf>,
        /// Max-profile YubiKey factor (milestone M3).
        #[arg(long)]
        yubikey: bool,
        /// Sign with this secret key (.key from `keygen --sign`).
        #[arg(long, value_name = "KEY")]
        sign: Option<PathBuf>,
        input: PathBuf,
        #[arg(short = 'o', long, value_name = "OUT")]
        output: PathBuf,
        #[arg(long, value_name = "FILE")]
        passphrase_file: Option<PathBuf>,
        /// Passphrase of the --sign key, from a file.
        #[arg(long, value_name = "FILE")]
        sign_passphrase_file: Option<PathBuf>,
    },
    /// Decrypt a file. Restores the original name unless -o names a file.
    Decrypt {
        /// Your secret key (.key).
        #[arg(
            short = 'i',
            long = "identity",
            value_name = "KEY",
            conflicts_with = "password"
        )]
        identity: Option<PathBuf>,
        /// Decrypt with a passphrase.
        #[arg(long)]
        password: bool,
        input: PathBuf,
        /// Output folder (default: current folder) or output file.
        #[arg(short = 'o', long, value_name = "DIR|FILE")]
        output: Option<PathBuf>,
        /// Signer's public key; required to decrypt a signed file.
        #[arg(long, value_name = "PUB")]
        signer: Option<PathBuf>,
        #[arg(long, value_name = "FILE")]
        passphrase_file: Option<PathBuf>,
    },
    /// Show a file's header (version, profile, stanzas, sizes). Never decrypts.
    Inspect {
        file: PathBuf,
        /// Print JSON.
        #[arg(long)]
        json: bool,
    },
    /// Print a public key's fingerprint.
    Fingerprint {
        #[arg(value_name = "PUB")]
        public_key: PathBuf,
    },
}

struct Ui {
    color: bool,
}

impl Ui {
    fn line(&self, label: &str, value: impl std::fmt::Display) {
        println!("{label:<11} {value}");
    }
    fn error(&self, op: &str, e: &Error) {
        let (red, reset) = if self.color {
            ("\x1b[31m", "\x1b[0m")
        } else {
            ("", "")
        };
        let mut err = std::io::stderr().lock();
        let _ = writeln!(err, "{red}pqmax: {op} failed{reset}");
        let _ = writeln!(err, "  cause   {e}");
        let _ = writeln!(err, "  remedy  {}", remedy(e));
    }
}

fn remedy(e: &Error) -> &'static str {
    match e {
        Error::Io(..) => "check the path and permissions",
        Error::Malformed(_) | Error::Truncated => {
            "the input is not a valid pqmax file or key, or it is damaged; nothing was written"
        }
        Error::Unsupported(_) => "use a build that supports this feature; nothing was written",
        Error::KdfParams(_) => {
            "the password stanzas ask for more key-derivation work than allowed (iterations or stanza count); the file may have been tampered with"
        }
        Error::NoKey => "use the secret key or passphrase the file was encrypted to",
        Error::BadKey(_) => "obtain a valid public key from the recipient",
        Error::HeaderAuth | Error::Chunk(_) | Error::FileTag | Error::Metadata(_) => {
            "the file was modified or damaged; no output was written"
        }
        Error::Signature(_) => "check the --signer key; the output was not written",
        Error::OutputExists(_) => "choose another output path or remove the existing file",
        Error::Passphrase(_) => "enter a passphrase of at least 20 characters",
        Error::Crypto(_) => "report this; the cryptographic module refused the operation",
    }
}

fn main() -> ExitCode {
    let mut cmd = Cli::command();
    if let Some(w) = std::env::var("COLUMNS")
        .ok()
        .and_then(|c| c.parse::<usize>().ok())
    {
        cmd = cmd.term_width(w);
    }
    let cli = match cmd
        .try_get_matches()
        .and_then(|m| Cli::from_arg_matches(&m))
    {
        Ok(c) => c,
        Err(e) => {
            let _ = e.print();
            return ExitCode::from(if e.use_stderr() { 2 } else { 0 });
        }
    };
    let color =
        !cli.no_color && std::env::var_os("NO_COLOR").is_none() && std::io::stderr().is_terminal();
    let ui = Ui { color };
    let (op, result) = match cli.cmd {
        Cmd::Keygen {
            profile,
            sign,
            out,
            passphrase_file,
        } => (
            "keygen",
            keygen(&ui, profile, sign, &out, passphrase_file.as_deref()),
        ),
        Cmd::Passphrase { words } => ("passphrase", passphrase(words)),
        Cmd::Encrypt {
            recipients,
            password,
            keyfile,
            yubikey,
            sign,
            input,
            output,
            passphrase_file,
            sign_passphrase_file,
        } => (
            "encrypt",
            encrypt(
                &ui,
                &recipients,
                password,
                keyfile.as_deref(),
                yubikey,
                sign.as_deref(),
                &input,
                &output,
                passphrase_file.as_deref(),
                sign_passphrase_file.as_deref(),
            ),
        ),
        Cmd::Decrypt {
            identity,
            password,
            input,
            output,
            signer,
            passphrase_file,
        } => (
            "decrypt",
            decrypt(
                &ui,
                identity.as_deref(),
                password,
                &input,
                output.as_deref(),
                signer.as_deref(),
                passphrase_file.as_deref(),
            ),
        ),
        Cmd::Inspect { file, json } => ("inspect", inspect(&ui, &file, json)),
        Cmd::Fingerprint { public_key } => ("fingerprint", fingerprint(&ui, &public_key)),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            ui.error(op, &e);
            ExitCode::from(e.exit_code() as u8)
        }
    }
}

type Res = Result<(), Error>;

/// Reads a passphrase from a file (one trailing newline removed) or the console.
fn read_passphrase(
    file: Option<&Path>,
    prompt: &str,
    confirm: bool,
) -> Result<Zeroizing<String>, Error> {
    if let Some(p) = file {
        let raw = Zeroizing::new(
            fs::read_to_string(p)
                .map_err(|e| Error::Io(format!("reading passphrase file {}", p.display()), e))?,
        );
        let t = raw
            .strip_suffix("\r\n")
            .or_else(|| raw.strip_suffix('\n'))
            .unwrap_or(&raw);
        return Ok(Zeroizing::new(t.to_string()));
    }
    let a = Zeroizing::new(
        rpassword::prompt_password(prompt)
            .map_err(|e| Error::Io("reading passphrase from the console".into(), e))?,
    );
    if confirm {
        let b = Zeroizing::new(
            rpassword::prompt_password("Repeat passphrase: ")
                .map_err(|e| Error::Io("reading passphrase from the console".into(), e))?,
        );
        if *a != *b {
            return Err(Error::Passphrase("the two entries differ".into()));
        }
    }
    Ok(a)
}

fn new_passphrase(file: Option<&Path>) -> Result<Zeroizing<String>, Error> {
    let p = read_passphrase(file, "New passphrase: ", true)?;
    if p.chars().count() < MIN_PASSPHRASE_CHARS {
        return Err(Error::Passphrase(format!(
            "at least {MIN_PASSPHRASE_CHARS} characters are required (Standard profile)"
        )));
    }
    Ok(p)
}

/// PBKDF2 iteration count for a new password stanza: measured here to take at
/// least 1 s (+10 %), clamped to [600,000, 2^26] (FORMAT.md §3.3).
fn calibrated() -> Result<u32, Error> {
    let (n, _probe_time) = payload::calibrate_iterations(Duration::from_secs(1))?;
    Ok(n)
}

fn max_only(what: &str) -> Error {
    Error::Unsupported(format!(
        "{what} is a Max-profile factor (milestone M3); Standard files do not use it"
    ))
}

fn keygen(ui: &Ui, profile: ProfileArg, sign: bool, out: &Path, pf: Option<&Path>) -> Res {
    if matches!(profile, ProfileArg::Max) {
        return Err(Error::Unsupported(
            "--profile max is implemented in milestone M3".into(),
        ));
    }
    let pub_path = with_ext(out, "pub");
    let key_path = with_ext(out, "key");
    for p in [&pub_path, &key_path] {
        if p.exists() {
            return Err(Error::OutputExists(p.clone()));
        }
    }
    let pass = new_passphrase(pf)?;
    let iterations = calibrated()?;
    let sb = SecretBundle::generate(Profile::Standard, sign)?;
    payload::write_secret_key_file(&key_path, &sb, pass.as_bytes(), iterations)?;
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&pub_path)
        .map_err(|e| Error::Io(format!("creating {}", pub_path.display()), e))?;
    f.write_all(&sb.public.to_bytes())
        .map_err(|e| Error::Io(format!("writing {}", pub_path.display()), e))?;
    let fp = sb.public.fingerprint();
    ui.line("public", pub_path.display());
    ui.line(
        "secret",
        format!(
            "{} (PBKDF2-HMAC-SHA-384, {} iterations)",
            key_path.display(),
            group(iterations as u64)
        ),
    );
    ui.line(
        "profile",
        if sign {
            "standard, signing"
        } else {
            "standard"
        },
    );
    ui.line("fingerprint", fingerprint_hex(&fp));
    ui.line("short", fingerprint_short(&fp));
    Ok(())
}

fn with_ext(base: &Path, ext: &str) -> PathBuf {
    let mut s = base.as_os_str().to_owned();
    s.push(".");
    s.push(ext);
    PathBuf::from(s)
}

fn passphrase(_words: Option<u32>) -> Res {
    Err(Error::Unsupported(
        "passphrase generation needs the EFF large wordlist, whose source is awaiting a decision (the crates.io package is AGPL-3.0); type a passphrase of at least 20 characters instead".into(),
    ))
}

#[allow(clippy::too_many_arguments)]
fn encrypt(
    ui: &Ui,
    recipients: &[PathBuf],
    password: bool,
    keyfile: Option<&Path>,
    yubikey: bool,
    sign: Option<&Path>,
    input: &Path,
    output: &Path,
    pf: Option<&Path>,
    spf: Option<&Path>,
) -> Res {
    if keyfile.is_some() {
        return Err(max_only("--keyfile"));
    }
    if yubikey {
        return Err(max_only("--yubikey"));
    }
    if recipients.is_empty() && !password {
        return Err(Error::Malformed(
            "no recipients: give -r <pub> and/or --password".into(),
        ));
    }
    let pubs = recipients
        .iter()
        .map(|p| payload::read_public_key_file(p))
        .collect::<Result<Vec<_>, _>>()?;
    let signer = match sign {
        Some(k) => {
            let pass = read_passphrase(spf, &format!("Passphrase for {}: ", k.display()), false)?;
            Some(payload::read_secret_key_file(k, pass.as_bytes())?)
        }
        None => None,
    };
    let pass = if password {
        Some(new_passphrase(pf)?)
    } else {
        None
    };
    let iterations = if password { calibrated()? } else { 0 };
    let mut specs: Vec<RecipientSpec<'_>> = pubs.iter().map(RecipientSpec::Public).collect();
    if let Some(p) = &pass {
        specs.push(RecipientSpec::Passphrase {
            passphrase: p.as_bytes(),
            iterations,
        });
    }
    let req = EncryptRequest {
        recipients: specs,
        signer: signer.as_ref(),
        secret_key_file: false,
    };
    payload::encrypt_file(input, output, &req)?;
    ui.line(
        "encrypted",
        format!("{} -> {}", input.display(), output.display()),
    );
    ui.line("profile", "standard");
    let mut who = Vec::new();
    if !pubs.is_empty() {
        who.push(format!(
            "{} public key{}",
            pubs.len(),
            if pubs.len() == 1 { "" } else { "s" }
        ));
    }
    if password {
        who.push(format!(
            "1 passphrase (PBKDF2-HMAC-SHA-384, {} iterations)",
            group(iterations as u64)
        ));
    }
    ui.line("recipients", who.join(", "));
    ui.line(
        "signed",
        match &signer {
            Some(s) => format!("yes, {}", fingerprint_short(&s.public.fingerprint())),
            None => "no".into(),
        },
    );
    Ok(())
}

fn decrypt(
    ui: &Ui,
    identity: Option<&Path>,
    password: bool,
    input: &Path,
    output: Option<&Path>,
    signer: Option<&Path>,
    pf: Option<&Path>,
) -> Res {
    let signer = signer.map(payload::read_public_key_file).transpose()?;
    let dest = match output {
        None => Destination::Dir(PathBuf::from(".")),
        Some(p) if p.is_dir() => Destination::Dir(p.to_path_buf()),
        Some(p) => Destination::File(p.to_path_buf()),
    };
    let (path, d) = match (identity, password) {
        (Some(k), false) => {
            let pass = read_passphrase(pf, &format!("Passphrase for {}: ", k.display()), false)?;
            let sb = payload::read_secret_key_file(k, pass.as_bytes())?;
            payload::decrypt_file(input, &dest, &Identity::Secret(&sb), signer.as_ref())?
        }
        (None, true) => {
            let pass = read_passphrase(pf, "Passphrase: ", false)?;
            payload::decrypt_file(
                input,
                &dest,
                &Identity::Passphrase(pass.as_bytes()),
                signer.as_ref(),
            )?
        }
        _ => {
            return Err(Error::Malformed(
                "give exactly one of -i <key> or --password".into(),
            ));
        }
    };
    ui.line(
        "decrypted",
        format!("{} -> {}", input.display(), path.display()),
    );
    ui.line("size", format!("{} bytes", group(d.meta.size)));
    if let Some(fp) = d.signer_fingerprint {
        ui.line(
            "signature",
            format!(
                "verified (ML-DSA-87 + ECDSA P-384), {}",
                fingerprint_short(&fp)
            ),
        );
    }
    Ok(())
}

fn inspect(ui: &Ui, file: &Path, json: bool) -> Res {
    let i = payload::inspect(file)?;
    let h = &i.header;
    let stanzas: Vec<&str> = h.stanzas.iter().map(|s| s.type_name()).collect();
    if json {
        let list = stanzas
            .iter()
            .map(|s| format!("\"{s}\""))
            .collect::<Vec<_>>()
            .join(", ");
        println!(
            "{{\"format_version\": 1, \"profile\": \"{}\", \"signed\": {}, \"secret_key_file\": {}, \"stanzas\": [{list}], \"chunk_size\": {}, \"chunks\": {}, \"stream_bytes\": {}, \"file_bytes\": {}}}",
            h.profile.name(),
            h.signed(),
            h.is_secret_key(),
            pqmax_core::CHUNK_SIZE,
            i.chunks,
            i.stream_len,
            i.total_len
        );
        return Ok(());
    }
    ui.line("format", "pqmax version 1");
    ui.line("profile", h.profile.name());
    ui.line(
        "algorithms",
        "ML-KEM-1024 + ECDH P-384, HKDF-SHA-384, AES-256-GCM, HMAC-SHA-384",
    );
    ui.line(
        "signed",
        if h.signed() {
            "yes (ML-DSA-87 + ECDSA P-384; signer hidden until decryption)"
        } else {
            "no"
        },
    );
    if h.is_secret_key() {
        ui.line("kind", "secret-key file");
    }
    ui.line(
        "stanzas",
        format!("{}: {}", stanzas.len(), stanzas.join("; ")),
    );
    ui.line(
        "chunks",
        format!(
            "{} x {} bytes",
            i.chunks,
            group(pqmax_core::CHUNK_SIZE as u64)
        ),
    );
    ui.line(
        "stream",
        format!("{} bytes (metadata + contents)", group(i.stream_len)),
    );
    ui.line("file", format!("{} bytes", group(i.total_len)));
    Ok(())
}

fn fingerprint(ui: &Ui, p: &Path) -> Res {
    let b = payload::read_public_key_file(p)?;
    let fp = b.fingerprint();
    ui.line("fingerprint", fingerprint_hex(&fp));
    ui.line("short", fingerprint_short(&fp));
    ui.line(
        "profile",
        if b.signing.is_some() {
            "standard, signing"
        } else {
            "standard"
        },
    );
    Ok(())
}

fn group(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    out
}
