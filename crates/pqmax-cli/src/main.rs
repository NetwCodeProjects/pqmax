//! `pqmax`: post-quantum file encryption (SPEC §7). Standard and Max profiles.
//!
//! Max carries HQC-256 as an uncredited extra layer with CVE-2025-52473
//! documented (owner decision, msg 274; docs/HQC-CVE-REVIEW.md).
#![forbid(unsafe_code)]

mod detect;

use std::fs;
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use clap::{CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum};
use detect::{KEYS_DIR, profile_of};
use pqmax_core::keys::{PublicBundle, SecretBundle, fingerprint_hex, fingerprint_short};
use pqmax_core::max::{
    self, AnyPublic, MaxEncryptRequest, MaxIdentity, MaxPublic, MaxRecipient, MaxSecret,
    PasswordFactors, PasswordParams,
};
use pqmax_core::payload::{self, Destination, EncryptRequest, Identity, RecipientSpec};
use pqmax_core::{Error, MIN_PASSPHRASE_CHARS, Profile, wordlist};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "pqmax",
    version,
    about = "Post-quantum file encryption. Standard profile: ML-KEM-1024 + ECDH P-384, AES-256-GCM. Max profile: ML-KEM-1024 + FrodoKEM + Classic McEliece + HQC + ECDH P-521, three ciphers.",
    after_help = "Passphrases are read from the console without echo. --passphrase-file reads one from a file (for automation and tests); never pass a passphrase as an argument. Max without --keyfile always uses a generated 10-word passphrase, shown once on the terminal. Generated passphrases use the EFF Large Wordlist (Electronic Frontier Foundation, eff.org/dice, CC BY 3.0 US)."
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
    /// Make a key pair: pqmax.pub (share it) and pqmax.key (keep it; encrypted to a passphrase);
    /// with signing keys, pqmax-with-sig.pub and pqmax-with-sig.key.
    /// Plain `pqmax keygen` puts them in a keys folder here, where encrypt and decrypt find
    /// them; with any option they go where -o says (default: this folder).
    /// On a console it asks for the profile (default max) and whether to add signing keys
    /// (default no), unless --profile, --sign or --no-sign answer it.
    Keygen {
        /// max (default) or standard.
        #[arg(long, value_enum)]
        profile: Option<ProfileArg>,
        /// Also make signing keys (Standard: ML-DSA-87 + ECDSA P-384; Max: + SLH-DSA-SHAKE-256s, ECDSA P-521).
        #[arg(long, conflicts_with = "no_sign")]
        sign: bool,
        /// No signing keys, without asking.
        #[arg(long)]
        no_sign: bool,
        /// Base name of the two output files [default: pqmax, or pqmax-with-sig with signing keys].
        #[arg(short = 'o', long)]
        out: Option<PathBuf>,
        /// Read the new passphrase from this file instead of the console (Max: only with --keyfile).
        #[arg(long, value_name = "FILE")]
        passphrase_file: Option<PathBuf>,
        /// Generate the passphrase (8 EFF words Standard, 10 Max) and show it once on the terminal.
        #[arg(long, conflicts_with = "passphrase_file")]
        generate: bool,
        /// Max: key-file factor; with it you may type your own passphrase (20+ characters).
        #[arg(long, value_name = "FILE")]
        keyfile: Option<PathBuf>,
        /// Max: YubiKey factor (refused: untested on hardware).
        #[arg(long)]
        yubikey: bool,
    },
    /// Print a generated passphrase (EFF Large Wordlist, eff.org/dice, CC BY 3.0 US).
    Passphrase {
        /// Profile: sets the default and minimum word count (standard 8, max 10).
        #[arg(long, value_enum)]
        profile: Option<ProfileArg>,
        /// Number of words (at least the profile minimum, at most 64).
        #[arg(long)]
        words: Option<usize>,
    },
    /// Encrypt a file to public keys and/or a passphrase. Writes redacted.pqx unless -o names the output.
    /// Without -r or --password it uses the public key in .\keys; on a console it asks
    /// whether to sign when .\keys holds a signing key.
    #[command(visible_alias = "e", alias = "E")]
    Encrypt {
        /// Profile; by default taken from the recipients' keys (Standard if only --password).
        #[arg(long, value_enum)]
        profile: Option<ProfileArg>,
        /// Recipient's public key (.pub). Repeat for several recipients. Default: the one in .\keys.
        #[arg(short = 'r', long = "recipient", value_name = "PUBLIC KEY")]
        recipients: Vec<PathBuf>,
        /// Also encrypt to a passphrase (typed, 20+ characters, or --generate; Max without --keyfile: always generated).
        #[arg(long)]
        password: bool,
        /// Generate the passphrase and show it once on the terminal.
        #[arg(long, requires = "password", conflicts_with = "passphrase_file")]
        generate: bool,
        /// Max: key-file factor of the passphrase recipient.
        #[arg(long, value_name = "FILE")]
        keyfile: Option<PathBuf>,
        /// Max: YubiKey factor (refused: untested on hardware).
        #[arg(long)]
        yubikey: bool,
        /// Sign with this secret key (.key from `keygen --sign`). Without it, on a console,
        /// pqmax asks whether to sign with the signing key in .\keys.
        #[arg(long, value_name = "KEY")]
        sign: Option<PathBuf>,
        /// The file to encrypt.
        #[arg(value_name = "FILE")]
        input: PathBuf,
        /// Output file (default: redacted.pqx in the current folder, then redacted-2.pqx, ...;
        /// never named after the input, never overwritten).
        #[arg(short = 'o', long, value_name = "OUTPUT")]
        output: Option<PathBuf>,
        /// Read the new passphrase from this file instead of the console.
        #[arg(long, value_name = "FILE")]
        passphrase_file: Option<PathBuf>,
        /// Passphrase of the --sign key, from a file.
        #[arg(long, value_name = "FILE")]
        sign_passphrase_file: Option<PathBuf>,
        /// Max: key file of the --sign key.
        #[arg(long, value_name = "FILE")]
        sign_keyfile: Option<PathBuf>,
    },
    /// Decrypt a file. Restores the original name unless -o names a file.
    /// Without -i or --password it offers the secret key in .\keys; a signed file is
    /// checked against the signing public keys in .\keys unless --signer names one.
    #[command(visible_alias = "d", alias = "D")]
    Decrypt {
        /// Your secret key (.key). Default: the one in .\keys.
        #[arg(
            short = 'i',
            long = "identity",
            value_name = "KEY FILE",
            conflicts_with = "password"
        )]
        identity: Option<PathBuf>,
        /// Decrypt with a passphrase instead of a key file.
        #[arg(long)]
        password: bool,
        /// The encrypted file (.pqx).
        #[arg(value_name = "ENCRYPTED FILE")]
        input: PathBuf,
        /// Output folder (default: current folder, original name restored) or output file.
        #[arg(short = 'o', long, value_name = "FOLDER OR FILE")]
        output: Option<PathBuf>,
        /// Signer's public key. Default for a signed file: the signing public keys in .\keys.
        #[arg(long, value_name = "PUBLIC KEY")]
        signer: Option<PathBuf>,
        /// Read the passphrase from this file instead of the console.
        #[arg(long, value_name = "FILE")]
        passphrase_file: Option<PathBuf>,
        /// Max: key file of the -i key or of the --password stanza.
        #[arg(long, value_name = "FILE")]
        keyfile: Option<PathBuf>,
        /// Max: YubiKey factor (refused: untested on hardware).
        #[arg(long)]
        yubikey: bool,
    },
    /// Show a file's header (version, profile, stanzas, sizes). Never decrypts.
    Inspect {
        /// The encrypted file (.pqx).
        #[arg(value_name = "ENCRYPTED FILE")]
        file: PathBuf,
        /// Print JSON.
        #[arg(long)]
        json: bool,
    },
    /// Print a public key's fingerprint.
    Fingerprint {
        #[arg(value_name = "PUBLIC KEY")]
        public_key: PathBuf,
    },
}

struct Ui {
    color: bool,
}

/// Colour on standard output / standard error: only on a console, and never with
/// --no-color or NO_COLOR. Colour never changes the words, spacing or wrapping.
static COLOR_OUT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static COLOR_ERR: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

const GREY: &str = "90";
const RED: &str = "91";
const GREEN: &str = "92";
const YELLOW: &str = "93";
const BLUE: &str = "94";
const CYAN: &str = "96";
const HEADING: &str = "1;97";
const PASSPHRASE: &str = "1;92";

fn color_out() -> bool {
    COLOR_OUT.load(std::sync::atomic::Ordering::Relaxed)
}
fn color_err() -> bool {
    COLOR_ERR.load(std::sync::atomic::Ordering::Relaxed)
}

/// `text` in colour `code` when `on`, else unchanged.
fn paint(on: bool, code: &str, text: &str) -> String {
    if on && !text.is_empty() {
        format!("\x1b[{code}m{text}\x1b[0m")
    } else {
        text.to_string()
    }
}

/// Colours a wrapped block: the first `label_w` columns of each line grey (the
/// label or its indent), the rest in `code` (none when `code` is empty).
fn tint_block(on: bool, block: &str, label_w: usize, code: &str) -> String {
    if !on {
        return block.to_string();
    }
    let mut out = String::with_capacity(block.len() + 32);
    for line in block.split_inclusive('\n') {
        let (body, nl) = match line.strip_suffix('\n') {
            Some(b) => (b, "\n"),
            None => (line, ""),
        };
        let cut = body
            .char_indices()
            .nth(label_w)
            .map_or(body.len(), |(i, _)| i);
        let (label, rest) = body.split_at(cut);
        out.push_str(&if label.trim().is_empty() {
            label.to_string()
        } else {
            paint(true, GREY, label)
        });
        out.push_str(&if code.is_empty() {
            rest.to_string()
        } else {
            paint(true, code, rest)
        });
        out.push_str(nl);
    }
    out
}

/// Normal and error output fits in this many columns. A single word longer than
/// the space left (a 128-hex fingerprint, a long path) stays whole on its line;
/// passphrases and JSON are never wrapped (docs/USAGE.md, "Rules").
const WIDTH: usize = 60;
/// Width of the label column in `label value` lines, including its trailing space.
const LABEL_COL: usize = 12;

/// Word-wraps `text` after `first` to [`WIDTH`] columns; continuation lines are
/// indented by `indent` spaces. Always ends with a newline.
fn wrap(first: &str, text: &str, indent: usize) -> String {
    let mut out = String::from(first);
    let mut col = first.chars().count();
    let mut at_start = true;
    for word in text.split(' ').filter(|w| !w.is_empty()) {
        let w = word.chars().count();
        if !at_start && col + 1 + w > WIDTH {
            out.push('\n');
            out.push_str(&" ".repeat(indent));
            col = indent;
            at_start = true;
        }
        if !at_start {
            out.push(' ');
            col += 1;
        }
        out.push_str(word);
        col += w;
        at_start = false;
    }
    out.push('\n');
    out
}

impl Ui {
    fn line(&self, label: &str, value: impl std::fmt::Display) {
        self.line_marked(label, value, &[]);
    }
    /// A `label value` line; on a console the label is grey and each `(text, colour)`
    /// mark is coloured where it appears whole on one line (a key path, "verified").
    fn line_marked(&self, label: &str, value: impl std::fmt::Display, marks: &[(&str, &str)]) {
        if STEP_SHOWN.swap(false, std::sync::atomic::Ordering::Relaxed) {
            eprintln!();
        }
        let first = format!("{label:<LABEL_COL$}");
        let mut out = wrap(&first, &value.to_string(), LABEL_COL);
        if color_out() {
            for (text, code) in marks {
                if text.is_empty() {
                    continue;
                }
                if let Some(i) = out[first.len()..].find(text) {
                    let i = i + first.len();
                    out.replace_range(i..i + text.len(), &paint(true, code, text));
                }
            }
            if !label.is_empty() {
                out.replace_range(0..first.len(), &paint(true, GREY, &first));
            }
        }
        print!("{out}");
    }
    /// A `label value` line that is never wrapped, so a short fingerprint stays on
    /// one line (fingerprints are exempt from the 60-column rule).
    fn line_unwrapped(&self, label: &str, value: impl std::fmt::Display) {
        if STEP_SHOWN.swap(false, std::sync::atomic::Ordering::Relaxed) {
            eprintln!();
        }
        let first = format!("{label:<LABEL_COL$}");
        let first = if label.is_empty() {
            first
        } else {
            paint(color_out(), GREY, &first)
        };
        println!("{first}{value}");
    }
    fn error(&self, op: &str, e: &CliError) {
        let mut err = std::io::stderr().lock();
        let _ = writeln!(
            err,
            "{}",
            paint(self.color, RED, &format!("pqmax: {op} failed"))
        );
        let cause = e.cause.clone().unwrap_or_else(|| e.err.to_string());
        let _ = write!(
            err,
            "{}",
            tint_block(self.color, &wrap("  cause   ", &cause, 10), 10, YELLOW)
        );
        let _ = write!(
            err,
            "{}",
            tint_block(
                self.color,
                &wrap("  remedy  ", e.remedy.unwrap_or_else(|| remedy(&e.err)), 10),
                10,
                ""
            )
        );
    }
}

/// An error plus, for CLI refusals, a remedy more specific than the class default.
struct CliError {
    err: Error,
    /// Shown instead of the error's own text, when the CLI knows more (which key).
    cause: Option<String>,
    remedy: Option<&'static str>,
}

impl From<Error> for CliError {
    fn from(err: Error) -> Self {
        CliError {
            err,
            cause: None,
            remedy: None,
        }
    }
}

/// A refusal with exit code 4 (input/usage), its cause and its remedy.
fn refuse(cause: impl Into<String>, remedy: &'static str) -> CliError {
    CliError {
        err: Error::Unsupported(cause.into()),
        cause: None,
        remedy: Some(remedy),
    }
}

const MAX_PASS_REMEDY: &str =
    "type the passphrase shown when the key was made, with single spaces between the words";
const STD_PASS_REMEDY: &str = "type the passphrase set when the key was made";

/// A secret key that does not open (exit 6) says which key and what to check.
fn wrong_passphrase(key: &Path, max: bool, keyfile: bool) -> impl Fn(Error) -> CliError + '_ {
    move |e| match e {
        Error::NoKey => CliError {
            err: e,
            cause: Some(format!(
                "wrong passphrase{} for {}",
                if keyfile { " or key file" } else { "" },
                key.display()
            )),
            remedy: Some(if max {
                MAX_PASS_REMEDY
            } else {
                STD_PASS_REMEDY
            }),
        },
        e => e.into(),
    }
}

const YUBIKEY_CAUSE: &str = "--yubikey: the YubiKey factor is implemented behind a trait with a test double only; it is untested on hardware, so this build refuses it";
const YUBIKEY_REMEDY: &str = "omit --yubikey; use --keyfile as the second factor";
const TYPED_MAX_REMEDY: &str = "omit --passphrase-file and let pqmax generate a 10-word passphrase (shown once on the terminal), or add --keyfile <FILE> to use your own passphrase of at least 20 characters";
const GENERATED_REMEDY: &str = "run the command in a console window without redirecting standard output; or, in Max, add --keyfile <FILE> and use your own passphrase of at least 20 characters";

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

/// Stack for the worker thread. liboqs Classic McEliece-8192128 key generation
/// keeps large arrays on the stack and overflows the 1 MiB Windows main-thread
/// stack (measured: STATUS_STACK_OVERFLOW in M3). Safe std API; no linker flag.
const WORKER_STACK: usize = 64 * 1024 * 1024;

fn main() -> ExitCode {
    match std::thread::Builder::new()
        .name("pqmax".into())
        .stack_size(WORKER_STACK)
        .spawn(real_main)
    {
        Ok(h) => h.join().unwrap_or(ExitCode::from(11)),
        Err(e) => {
            eprintln!(
                "pqmax: start failed
  cause   cannot start the worker thread: {e}
  remedy  free memory and retry"
            );
            ExitCode::from(3)
        }
    }
}

fn real_main() -> ExitCode {
    // Help wraps to COLUMNS when set, else to the console width (clap, at most
    // 100), and to 60 columns when redirected, so piped help is stable and narrow.
    let mut cmd = Cli::command();
    if let Some(w) = std::env::var("COLUMNS")
        .ok()
        .and_then(|c| c.parse::<usize>().ok())
    {
        cmd = cmd.term_width(w);
    } else if !std::io::stdout().is_terminal() {
        cmd = cmd.term_width(WIDTH);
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
    let allowed = !cli.no_color && std::env::var_os("NO_COLOR").is_none();
    let color = allowed && std::io::stderr().is_terminal();
    COLOR_ERR.store(color, std::sync::atomic::Ordering::Relaxed);
    COLOR_OUT.store(
        allowed && std::io::stdout().is_terminal(),
        std::sync::atomic::Ordering::Relaxed,
    );
    let ui = Ui { color };
    let (op, result) = match cli.cmd {
        Cmd::Keygen {
            profile,
            sign,
            no_sign,
            out,
            passphrase_file,
            generate,
            keyfile,
            yubikey,
        } => (
            "keygen",
            {
                // Plain `pqmax keygen` (no option at all) writes into .\keys.
                let plain = profile.is_none()
                    && !sign
                    && !no_sign
                    && out.is_none()
                    && passphrase_file.is_none()
                    && !generate
                    && keyfile.is_none()
                    && !yubikey;
                keygen_choices(profile, sign, no_sign).map(|(profile, sign)| {
                    let base = match out {
                        Some(o) => o,
                        None if plain => Path::new(KEYS_DIR).join(default_key_base(sign)),
                        None => default_key_base(sign),
                    };
                    (profile, sign, base)
                })
            }
            .and_then(|(profile, sign, base)| {
                keygen(
                    &ui,
                    profile,
                    sign,
                    &base,
                    passphrase_file.as_deref(),
                    generate,
                    keyfile.as_deref(),
                    yubikey,
                )
            }),
        ),
        Cmd::Passphrase { profile, words } => ("passphrase", passphrase(profile, words)),
        Cmd::Encrypt {
            profile,
            recipients,
            password,
            generate,
            keyfile,
            yubikey,
            sign,
            input,
            output,
            passphrase_file,
            sign_passphrase_file,
            sign_keyfile,
        } => (
            "encrypt",
            output.map_or_else(default_output, Ok).and_then(|output| {
                let recipients = if recipients.is_empty() && !password {
                    vec![detect_recipient(&ui)?]
                } else {
                    recipients
                };
                let sign = match sign {
                    Some(k) => Some(k),
                    None => ask_sign(profile, &recipients)?,
                };
                encrypt(
                    &ui,
                    profile,
                    &recipients,
                    password,
                    generate,
                    keyfile.as_deref(),
                    yubikey,
                    sign.as_deref(),
                    &input,
                    &output,
                    passphrase_file.as_deref(),
                    sign_passphrase_file.as_deref(),
                    sign_keyfile.as_deref(),
                )
            }),
        ),
        Cmd::Decrypt {
            identity,
            password,
            input,
            output,
            signer,
            passphrase_file,
            keyfile,
            yubikey,
        } => (
            "decrypt",
            (|| {
                let identity = match (identity, password) {
                    (None, false) => Some(detect_identity(&ui, &input)?),
                    (i, _) => i,
                };
                let (signers, auto) = match signer {
                    Some(s) => (vec![s], false),
                    None => (detect_signers(&input)?, true),
                };
                decrypt(
                    &ui,
                    identity.as_deref(),
                    password,
                    &input,
                    output.as_deref(),
                    &signers,
                    auto,
                    passphrase_file.as_deref(),
                    keyfile.as_deref(),
                    yubikey,
                )
            })(),
        ),
        Cmd::Inspect { file, json } => ("inspect", inspect(&ui, &file, json)),
        Cmd::Fingerprint { public_key } => ("fingerprint", fingerprint(&ui, &public_key)),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            ui.error(op, &e);
            ExitCode::from(e.err.exit_code() as u8)
        }
    }
}

type Res = Result<(), CliError>;

/// Asks one question on the console and returns the answer, trimmed and in lower case.
/// Returns None when standard input is not a console (scripts, tests): the default applies.
fn ask(question: &str) -> Result<Option<String>, CliError> {
    Ok(ask_raw(question)?.map(|a| a.to_ascii_lowercase()))
}

/// [`ask`] keeping the answer's case (a path).
fn ask_raw(question: &str) -> Result<Option<String>, CliError> {
    if !std::io::stdin().is_terminal() {
        return Ok(None);
    }
    let mut err = std::io::stderr().lock();
    let _ = write!(err, "{} ", paint(color_err(), CYAN, question));
    let _ = err.flush();
    let mut line = String::new();
    std::io::stdin()
        .read_line(&mut line)
        .map_err(|e| Error::Io("reading an answer from the console".into(), e))?;
    Ok(Some(line.trim().to_string()))
}

/// Asks until `parse` accepts the answer (three tries); no console means `default`.
fn ask_until<T>(
    question: &str,
    default: T,
    parse: impl Fn(&str) -> Option<T>,
) -> Result<T, CliError> {
    for _ in 0..3 {
        match ask(question)? {
            None => return Ok(default),
            Some(a) => {
                if let Some(v) = parse(&a) {
                    return Ok(v);
                }
            }
        }
    }
    Err(refuse(
        "no valid answer after three tries",
        "answer with one of the choices shown, or give the choice as an option (see the command's --help)",
    ))
}

/// `max` is the default profile; an empty answer takes it.
fn profile_answer(a: &str) -> Option<ProfileArg> {
    match a {
        "" | "m" | "max" => Some(ProfileArg::Max),
        "s" | "std" | "standard" => Some(ProfileArg::Standard),
        _ => None,
    }
}

/// No signing keys is the default; an empty answer takes it.
fn sign_answer(a: &str) -> Option<bool> {
    match a {
        "" | "n" | "no" => Some(false),
        "y" | "yes" => Some(true),
        _ => None,
    }
}

/// Yes is the default; an empty answer takes it.
fn yes_answer(a: &str) -> Option<bool> {
    match a {
        "" | "y" | "yes" => Some(true),
        "n" | "no" => Some(false),
        _ => None,
    }
}

const NO_PUB_CAUSE: &str = "no -r or --password given, and no public key found in .\\keys";
const NO_PUB_REMEDY: &str = "run pqmax keygen (it puts its keys in .\\keys), move your keys into a keys folder here, or name a public key with -r";
const NO_KEY_CAUSE: &str = "no -i or --password given, and no secret key found in .\\keys";
const NO_KEY_REMEDY: &str =
    "name your secret key with -i, or use --password for a file encrypted to a passphrase";
const CANCELLED_REMEDY: &str =
    "run the command again and choose a key, or name it with -i; nothing was written";
const AUTO_SIGNER_REMEDY: &str = "put the sender's public key (with signing keys) in .\\keys, or name it with --signer; nothing was written";

/// Prints the files in .\keys that look like keys but were not read.
fn note_skipped(found: &detect::Found) {
    for (p, why) in &found.skipped {
        let block = wrap(
            &format!("{:<LABEL_COL$}", "note"),
            &format!("skipped {}: {why}", p.display()),
            LABEL_COL,
        );
        eprint!("{}", tint_block(color_err(), &block, LABEL_COL, YELLOW));
    }
}

fn scan_keys() -> Result<detect::Found, CliError> {
    let found = detect::scan(Path::new(KEYS_DIR))?;
    note_skipped(&found);
    Ok(found)
}

/// The answer to a numbered list.
enum Pick {
    NoConsole,
    Nothing,
    Item(usize),
}

/// Shows a numbered list on stderr and asks for a number (three tries). With
/// `allow_none`, 0 or Enter means none of them.
fn pick(
    heading: &str,
    items: &[String],
    question: &str,
    allow_none: bool,
) -> Result<Pick, CliError> {
    if !std::io::stdin().is_terminal() {
        return Ok(Pick::NoConsole);
    }
    {
        let mut err = std::io::stderr().lock();
        let _ = writeln!(err, "{heading}");
        if allow_none {
            let _ = writeln!(err, "  0  none");
        }
        for (i, item) in items.iter().enumerate() {
            let _ = writeln!(err, "  {}  {item}", i + 1);
        }
    }
    let range = if allow_none {
        format!("[0-{}, Enter = 0]", items.len())
    } else {
        format!("[1-{}]", items.len())
    };
    for _ in 0..3 {
        let Some(a) = ask(&format!("{question} {range}"))? else {
            return Ok(Pick::NoConsole);
        };
        if allow_none && (a.is_empty() || a == "0") {
            return Ok(Pick::Nothing);
        }
        if let Ok(n) = a.parse::<usize>() {
            if (1..=items.len()).contains(&n) {
                return Ok(Pick::Item(n - 1));
            }
        }
    }
    Err(refuse(
        "no valid answer after three tries",
        "answer with one of the numbers shown",
    ))
}

/// Asks for a key file path; Enter cancels. Quotes from "Copy as path" are removed.
fn ask_key_path(question: &str) -> Result<PathBuf, CliError> {
    let a = ask_raw(question)?.unwrap_or_default();
    let a = a.trim().trim_matches('"').trim();
    if a.is_empty() {
        return Err(refuse(
            "cancelled: no key file was chosen",
            CANCELLED_REMEDY,
        ));
    }
    Ok(PathBuf::from(a))
}

/// encrypt without -r or --password: the public key in .\keys, printed with its
/// path and fingerprint. Several: a numbered list on a console, else a refusal.
fn detect_recipient(ui: &Ui) -> Result<PathBuf, CliError> {
    let found = scan_keys()?;
    let pubs = &found.public;
    let i = match pubs.len() {
        0 => return Err(refuse(NO_PUB_CAUSE, NO_PUB_REMEDY)),
        1 => 0,
        _ => {
            let items: Vec<String> = pubs.iter().map(detect::PubKey::describe).collect();
            match pick(
                "Public keys in .\\keys:",
                &items,
                "Encrypt to which key?",
                false,
            )? {
                Pick::Item(i) => i,
                _ => {
                    return Err(refuse(
                        "several public keys in .\\keys, and no console to choose one",
                        "name the public key to encrypt to with -r",
                    ));
                }
            }
        }
    };
    let pp = pubs[i].path.display().to_string();
    ui.line_marked("public key", &pp, &[(&pp, BLUE)]);
    ui.line_unwrapped("", pubs[i].details());
    Ok(pubs[i].path.clone())
}

/// encrypt without --sign, on a console only: when .\keys holds a signing key of
/// the file's profile, asks whether to sign (default no). Scripts never sign
/// unless --sign is given.
fn ask_sign(
    profile: Option<ProfileArg>,
    recipients: &[PathBuf],
) -> Result<Option<PathBuf>, CliError> {
    if !std::io::stdin().is_terminal() {
        return Ok(None);
    }
    let target = match recipients.first() {
        Some(r) => profile_of(max::peek_profile(r)?),
        None => Some(match profile {
            Some(ProfileArg::Max) => Profile::Max,
            _ => Profile::Standard,
        }),
    };
    let found = scan_keys()?;
    let cands: Vec<&detect::SecretKey> = found
        .secret
        .iter()
        .filter(|s| Some(s.profile) == target && s.can_sign == Some(true))
        .collect();
    match cands.as_slice() {
        [] => Ok(None),
        [one] => {
            let yes = ask_until(
                &format!("Sign with {}? [y/N]", one.path.display()),
                false,
                sign_answer,
            )?;
            Ok(yes.then(|| one.path.clone()))
        }
        _ => {
            let items: Vec<String> = cands.iter().map(|s| s.describe()).collect();
            match pick(
                "Signing keys in .\\keys:",
                &items,
                "Sign with which key?",
                true,
            )? {
                Pick::Item(i) => Ok(Some(cands[i].path.clone())),
                _ => Ok(None),
            }
        }
    }
}

/// decrypt without -i or --password: offers the secret key in .\keys of the
/// file's profile ("Use keys found at …? [Y/n]"); no answers "Key file path".
/// Without a console a single key is used, and it is always printed.
fn detect_identity(ui: &Ui, input: &Path) -> Result<PathBuf, CliError> {
    let Some(file_profile) = profile_of(max::peek_profile(input)?) else {
        return Err(Error::Malformed("not a pqmax encrypted file".into()).into());
    };
    let found = scan_keys()?;
    let cands: Vec<&detect::SecretKey> = found
        .secret
        .iter()
        .filter(|s| s.profile == file_profile)
        .collect();
    let console = std::io::stdin().is_terminal();
    let path = match cands.as_slice() {
        [] if console => ask_key_path("No key found in .\\keys. Key file path (Enter to cancel):")?,
        [] => return Err(refuse(NO_KEY_CAUSE, NO_KEY_REMEDY)),
        [one] => {
            let use_it = ask_until(
                &format!("Use keys found at {}? [Y/n]", one.path.display()),
                true,
                yes_answer,
            )?;
            if use_it {
                one.path.clone()
            } else {
                ask_key_path("Key file path (Enter to cancel):")?
            }
        }
        _ => {
            let items: Vec<String> = cands.iter().map(|s| s.describe()).collect();
            match pick(
                "Secret keys in .\\keys:",
                &items,
                "Decrypt with which key?",
                false,
            )? {
                Pick::Item(i) => cands[i].path.clone(),
                _ => {
                    return Err(refuse(
                        "several secret keys in .\\keys, and no console to choose one",
                        "name your secret key with -i",
                    ));
                }
            }
        }
    };
    let kp = path.display().to_string();
    ui.line_marked("key", &kp, &[(&kp, BLUE)]);
    Ok(path)
}

/// decrypt without --signer: for a signed file, every signing public key in
/// .\keys of the file's profile. The core uses the one the signature names.
fn detect_signers(input: &Path) -> Result<Vec<PathBuf>, CliError> {
    let code = max::peek_profile(input)?;
    let signed = if code == Profile::Max.code() {
        max::inspect(input)?.header.signed()
    } else {
        payload::inspect(input)?.header.signed()
    };
    if !signed {
        return Ok(Vec::new());
    }
    let file_profile = profile_of(code);
    Ok(scan_keys()?
        .public
        .into_iter()
        .filter(|p| Some(p.profile()) == file_profile && p.can_sign())
        .map(|p| p.path)
        .collect())
}

/// A signature failure while the signer keys came from .\keys gets a remedy that says so.
fn signer_error(auto: bool) -> impl Fn(Error) -> CliError {
    move |e| match e {
        Error::Signature(_) if auto => CliError {
            err: e,
            cause: None,
            remedy: Some(AUTO_SIGNER_REMEDY),
        },
        e => e.into(),
    }
}

/// Creates .\keys for plain `keygen` when the keys go there.
fn make_keys_dir(key_path: &Path) -> Res {
    if key_path.parent() == Some(Path::new(KEYS_DIR)) {
        match fs::create_dir(KEYS_DIR) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(Error::Io(format!("creating {KEYS_DIR}"), e).into()),
        }
    }
    Ok(())
}

/// The base name of new key files when -o is not given: keys that can sign are
/// named apart, so the file name shows which key signs.
fn default_key_base(sign: bool) -> PathBuf {
    PathBuf::from(if sign { "pqmax-with-sig" } else { "pqmax" })
}

/// The keygen choices the flags did not give: asked on a console, else the defaults
/// (max, no signing keys).
fn keygen_choices(
    profile: Option<ProfileArg>,
    sign: bool,
    no_sign: bool,
) -> Result<(ProfileArg, bool), CliError> {
    let profile = match profile {
        Some(p) => p,
        None => ask_until(
            "Profile: max or standard? [max]",
            ProfileArg::Max,
            profile_answer,
        )?,
    };
    let sign = if sign || no_sign {
        sign
    } else {
        ask_until("Add a signing key? [y/N]", false, sign_answer)?
    };
    Ok((profile, sign))
}

/// The output of `encrypt` without -o: redacted.pqx in the current folder, then
/// redacted-2.pqx, redacted-3.pqx, ... It is never derived from the input name, which
/// would show on disk what the encrypted file holds; an existing file is never overwritten.
fn default_output() -> Result<PathBuf, CliError> {
    for n in 1..=9999u32 {
        let p = if n == 1 {
            PathBuf::from("redacted.pqx")
        } else {
            PathBuf::from(format!("redacted-{n}.pqx"))
        };
        if fs::symlink_metadata(&p).is_err() {
            return Ok(p);
        }
    }
    Err(refuse(
        "redacted.pqx through redacted-9999.pqx all exist in this folder",
        "name the output with -o, or move the old files",
    ))
}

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
        rpassword::prompt_password(paint(color_err(), CYAN, prompt))
            .map_err(|e| Error::Io("reading passphrase from the console".into(), e))?,
    );
    if confirm {
        let b = Zeroizing::new(
            rpassword::prompt_password(paint(color_err(), CYAN, "Repeat passphrase: "))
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
            "at least {MIN_PASSPHRASE_CHARS} characters are required"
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

fn max_only(what: &str) -> CliError {
    refuse(
        format!("{what} is a Max-profile factor; Standard files do not use it"),
        "omit it, or use --profile max",
    )
}

/// Profiles are never mixed in one operation (SPEC §5).
fn mixing(what: &str) -> CliError {
    refuse(
        format!("profile mixing: {what}"),
        "use keys and files of one profile in each command",
    )
}

/// A passphrase and the key-file bytes, if a key file is used.
type Factors = (Zeroizing<String>, Option<Zeroizing<Vec<u8>>>);

/// A generated passphrase (SPEC §3), shown once on the interactive terminal
/// only: never written to a file, a log or redirected output (FORMAT.md §10 choice 9).
fn show_generated(profile: Profile) -> Result<Zeroizing<String>, CliError> {
    if !std::io::stdout().is_terminal() {
        return Err(refuse(
            "a generated passphrase is shown only once, on an interactive terminal, and standard output is redirected",
            GENERATED_REMEDY,
        ));
    }
    let p = wordlist::generate(profile, wordlist::min_words(profile))?;
    let mut out = std::io::stdout().lock();
    let _ = write!(
        out,
        "{}",
        Zeroizing::new(passphrase_block(&p, color_out())).as_str()
    );
    let _ = out.flush();
    Ok(p)
}

/// The generated passphrase as shown on the console: set apart by blank lines,
/// on one line from the left edge (single spaces, as typed), so a copied line
/// carries no extra spaces.
/// On a console the heading is bold white and the passphrase bold green; the
/// colour codes sit outside the words, so a copied line is still only the words.
fn passphrase_block(p: &str, color: bool) -> String {
    // Sized up front so the string never reallocates (no stray copies to wipe).
    let mut s = String::with_capacity(p.len() + 160);
    s.push('\n');
    s.push_str(&paint(
        color,
        HEADING,
        "Your passphrase (shown once, stored nowhere):",
    ));
    s.push_str("\n\n");
    if color {
        s.push_str("\x1b[");
        s.push_str(PASSPHRASE);
        s.push('m');
    }
    s.push_str(p);
    if color {
        s.push_str("\x1b[0m");
    }
    s.push_str("\n\nWrite it down now. Type the words with single spaces.\n\n");
    s
}

/// Column where `done` starts on a finished progress line, so they line up.
const DONE_COL: usize = 41;

/// Set when a progress line was shown; the first result line after it is
/// preceded by a blank line on the console (see `Ui::line`).
static STEP_SHOWN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Runs one slow step (key generation, Argon2id, PBKDF2, a whole file). On a
/// console it shows `label` on stderr with a dot every half second, then
/// `done (N s)`; the dots stop at the 60-column line. With stderr redirected it
/// prints nothing, so scripted and tested output is unchanged.
fn step<T, E>(label: &str, f: impl FnOnce() -> Result<T, E>) -> Result<T, E> {
    if !std::io::stderr().is_terminal() {
        return f();
    }
    let start = std::time::Instant::now();
    eprint!("{label}");
    STEP_SHOWN.store(true, std::sync::atomic::Ordering::Relaxed);
    // Dots fill up to DONE_COL; the finished line is rewritten so `done` lines up.
    let fill = DONE_COL.saturating_sub(label.chars().count() + 2).max(3);
    let max_dots = fill;
    let (tx, rx) = std::sync::mpsc::channel::<()>();
    let r = std::thread::scope(|s| {
        s.spawn(move || {
            let mut dots = 0;
            while let Err(std::sync::mpsc::RecvTimeoutError::Timeout) =
                rx.recv_timeout(Duration::from_millis(500))
            {
                if dots < max_dots {
                    // The first dot brings the space after the label.
                    let dot = paint(color_err(), GREY, ".");
                    eprint!("{}{dot}", if dots == 0 { " " } else { "" });
                    dots += 1;
                }
            }
        });
        let r = f();
        drop(tx);
        r
    });
    let secs = start.elapsed().as_secs();
    let tail = match (&r, secs) {
        (Ok(_), 0) => "done".to_string(),
        (Ok(_), n) => format!("done ({n} s)"),
        (Err(_), _) => "stopped".to_string(),
    };
    let tail_code = if r.is_ok() { GREEN } else { RED };
    eprintln!(
        "\r{label} {} {}",
        paint(color_err(), GREY, &".".repeat(fill)),
        paint(color_err(), tail_code, &tail)
    );
    r
}

/// A new Standard passphrase: typed (20+ characters) or generated (8 words).
fn new_standard_passphrase(
    pf: Option<&Path>,
    generate: bool,
) -> Result<Zeroizing<String>, CliError> {
    if generate {
        show_generated(Profile::Standard)
    } else {
        Ok(new_passphrase(pf)?)
    }
}

/// Factors of a new Max passphrase (keygen, encrypt --password), SPEC §3:
/// without a key file the passphrase is always generated (10 words) and never
/// typed; with a key file it may be typed (20+ characters) or generated.
fn new_max_factors(
    pf: Option<&Path>,
    keyfile: Option<&Path>,
    yubikey: bool,
    generate: bool,
    what: &str,
) -> Result<Factors, CliError> {
    if yubikey {
        return Err(refuse(YUBIKEY_CAUSE, YUBIKEY_REMEDY));
    }
    match keyfile {
        Some(k) => {
            let kf = max::read_keyfile(k)?;
            let pass = if generate {
                show_generated(Profile::Max)?
            } else {
                new_passphrase(pf)?
            };
            Ok((pass, Some(kf)))
        }
        None => {
            if pf.is_some() {
                return Err(refuse(
                    format!(
                        "{what}: in Max a typed passphrase is accepted only together with --keyfile; without a key file pqmax generates a passphrase of 10 EFF words"
                    ),
                    TYPED_MAX_REMEDY,
                ));
            }
            Ok((show_generated(Profile::Max)?, None))
        }
    }
}

/// The factors that open an existing Max key or password stanza: the passphrase
/// as entered (checked by the key derivation itself) and the key file, if any.
fn entered_max_factors(
    pf: Option<&Path>,
    keyfile: Option<&Path>,
    yubikey: bool,
    prompt: &str,
) -> Result<Factors, CliError> {
    if yubikey {
        return Err(refuse(YUBIKEY_CAUSE, YUBIKEY_REMEDY));
    }
    let kf = keyfile.map(max::read_keyfile).transpose()?;
    Ok((read_passphrase(pf, prompt, false)?, kf))
}

fn factors<'a>(
    pass: &'a Zeroizing<String>,
    kf: &'a Option<Zeroizing<Vec<u8>>>,
) -> PasswordFactors<'a> {
    PasswordFactors {
        passphrase: pass.as_bytes(),
        keyfile: kf.as_ref().map(|k| &k[..]),
        yubikey: None,
    }
}

#[allow(clippy::too_many_arguments)]
fn keygen(
    ui: &Ui,
    profile: ProfileArg,
    sign: bool,
    out: &Path,
    pf: Option<&Path>,
    generate: bool,
    keyfile: Option<&Path>,
    yubikey: bool,
) -> Res {
    if matches!(profile, ProfileArg::Max) {
        return keygen_max(ui, sign, out, pf, generate, keyfile, yubikey);
    }
    if keyfile.is_some() {
        return Err(max_only("--keyfile"));
    }
    if yubikey {
        return Err(max_only("--yubikey"));
    }
    let pub_path = with_ext(out, "pub");
    let key_path = with_ext(out, "key");
    for p in [&pub_path, &key_path] {
        if p.exists() {
            return Err(Error::OutputExists(p.clone()).into());
        }
    }
    let pass = new_standard_passphrase(pf, generate)?;
    make_keys_dir(&key_path)?;
    let sb = step("Generating keys", || {
        SecretBundle::generate(Profile::Standard, sign)
    })?;
    let iterations = step("Locking the key (PBKDF2)", || {
        let n = calibrated()?;
        payload::write_secret_key_file(&key_path, &sb, pass.as_bytes(), n)?;
        Ok::<_, Error>(n)
    })?;
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&pub_path)
        .map_err(|e| Error::Io(format!("creating {}", pub_path.display()), e))?;
    f.write_all(&sb.public.to_bytes())
        .map_err(|e| Error::Io(format!("writing {}", pub_path.display()), e))?;
    let fp = sb.public.fingerprint();
    let pp = pub_path.display().to_string();
    ui.line_marked("public", &pp, &[(&pp, BLUE)]);
    let kp = key_path.display().to_string();
    ui.line_marked(
        "secret",
        format!(
            "{} (PBKDF2-HMAC-SHA-384, {} iterations)",
            key_path.display(),
            group(iterations as u64)
        ),
        &[(&kp, BLUE)],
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

fn keygen_max(
    ui: &Ui,
    sign: bool,
    out: &Path,
    pf: Option<&Path>,
    generate: bool,
    keyfile: Option<&Path>,
    yubikey: bool,
) -> Res {
    let pub_path = with_ext(out, "pub");
    let key_path = with_ext(out, "key");
    for p in [&pub_path, &key_path] {
        if p.exists() {
            return Err(Error::OutputExists(p.clone()).into());
        }
    }
    let (pass, kf) = new_max_factors(pf, keyfile, yubikey, generate, "keygen --profile max")?;
    make_keys_dir(&key_path)?;
    let sk = step("Generating keys", || MaxSecret::generate(sign))?;
    let params = PasswordParams::FLOOR;
    step("Locking the key (Argon2id, 2 GiB)", || {
        max::write_secret_key_file(&key_path, &sk, factors(&pass, &kf), params)
    })?;
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&pub_path)
        .map_err(|e| Error::Io(format!("creating {}", pub_path.display()), e))?;
    f.write_all(&sk.public.to_bytes())
        .map_err(|e| Error::Io(format!("writing {}", pub_path.display()), e))?;
    let fp = sk.public.fingerprint();
    let pp = pub_path.display().to_string();
    ui.line_marked("public", &pp, &[(&pp, BLUE)]);
    let kp = key_path.display().to_string();
    ui.line_marked(
        "secret",
        format!(
            "{} (Argon2id {} MiB, {} passes, {} lanes -> PBKDF2-HMAC-SHA-512 {}{})",
            key_path.display(),
            params.m_kib / 1024,
            params.t,
            params.p,
            group(params.pbkdf2_iterations as u64),
            if kf.is_some() { " -> key file" } else { "" }
        ),
        &[(&kp, BLUE)],
    );
    ui.line("profile", if sign { "max, signing" } else { "max" });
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

fn passphrase(profile: Option<ProfileArg>, words: Option<usize>) -> Res {
    let p = match profile {
        Some(ProfileArg::Max) => Profile::Max,
        _ => Profile::Standard,
    };
    let n = words.unwrap_or(wordlist::min_words(p));
    let pass = wordlist::generate(p, n).map_err(|e| CliError {
        err: e,
        cause: None,
        remedy: Some("use --words with at least 8 (standard) or 10 (max) and at most 64"),
    })?;
    println!("{}", pass.as_str());
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn encrypt(
    ui: &Ui,
    profile: Option<ProfileArg>,
    recipients: &[PathBuf],
    password: bool,
    generate: bool,
    keyfile: Option<&Path>,
    yubikey: bool,
    sign: Option<&Path>,
    input: &Path,
    output: &Path,
    pf: Option<&Path>,
    spf: Option<&Path>,
    skf: Option<&Path>,
) -> Res {
    let pubs = recipients
        .iter()
        .map(|p| AnyPublic::read(p))
        .collect::<Result<Vec<_>, _>>()?;
    let from_keys = pubs.first().map(AnyPublic::profile);
    if pubs.iter().any(|p| Some(p.profile()) != from_keys) {
        return Err(mixing(
            "the recipients' public keys are of different profiles",
        ));
    }
    let chosen = match (profile, from_keys) {
        (Some(ProfileArg::Max), Some(Profile::Standard))
        | (Some(ProfileArg::Standard), Some(Profile::Max)) => {
            return Err(mixing("--profile differs from the recipients' public keys"));
        }
        (Some(ProfileArg::Max), _) | (None, Some(Profile::Max)) => Profile::Max,
        _ => Profile::Standard,
    };
    if chosen == Profile::Max {
        let pubs: Vec<MaxPublic> = pubs
            .into_iter()
            .filter_map(|p| match p {
                AnyPublic::Max(m) => Some(m),
                AnyPublic::Standard(_) => None,
            })
            .collect();
        return encrypt_max(
            ui, &pubs, password, generate, keyfile, yubikey, sign, input, output, pf, spf, skf,
        );
    }
    if skf.is_some() {
        return Err(max_only("--sign-keyfile"));
    }
    if keyfile.is_some() {
        return Err(max_only("--keyfile"));
    }
    if yubikey {
        return Err(max_only("--yubikey"));
    }
    if recipients.is_empty() && !password {
        return Err(
            Error::Malformed("no recipients: give -r <pub> and/or --password".into()).into(),
        );
    }
    let pubs: Vec<_> = pubs
        .into_iter()
        .filter_map(|p| match p {
            AnyPublic::Standard(s) => Some(s),
            AnyPublic::Max(_) => None,
        })
        .collect();
    let signer = match sign {
        Some(k) => {
            if max::peek_profile(k)? == Profile::Max.code() {
                return Err(mixing(
                    "the --sign key is a Max key and the file is Standard",
                ));
            }
            let pass = read_passphrase(spf, &format!("Passphrase for {}: ", k.display()), false)?;
            Some(
                step("Unlocking the key (PBKDF2)", || {
                    payload::read_secret_key_file(k, pass.as_bytes())
                })
                .map_err(wrong_passphrase(k, false, false))?,
            )
        }
        None => None,
    };
    let pass = if password {
        Some(new_standard_passphrase(pf, generate)?)
    } else {
        None
    };
    let iterations = if password {
        step("Measuring PBKDF2", calibrated)?
    } else {
        0
    };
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
    step("Encrypting", || payload::encrypt_file(input, output, &req))?;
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
    ui.line_marked(
        "signed",
        match &signer {
            Some(s) => format!("yes, {}", fingerprint_short(&s.public.fingerprint())),
            None => "no".into(),
        },
        &[("yes", GREEN)],
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn encrypt_max(
    ui: &Ui,
    pubs: &[MaxPublic],
    password: bool,
    generate: bool,
    keyfile: Option<&Path>,
    yubikey: bool,
    sign: Option<&Path>,
    input: &Path,
    output: &Path,
    pf: Option<&Path>,
    spf: Option<&Path>,
    skf: Option<&Path>,
) -> Res {
    if yubikey {
        return Err(refuse(YUBIKEY_CAUSE, YUBIKEY_REMEDY));
    }
    if keyfile.is_some() && !password {
        return Err(refuse(
            "--keyfile without --password: the key file is a factor of a passphrase recipient",
            "add --password, or omit --keyfile",
        ));
    }
    if pubs.is_empty() && !password {
        return Err(
            Error::Malformed("no recipients: give -r <pub> and/or --password".into()).into(),
        );
    }
    let signer = match sign {
        Some(k) => {
            if max::peek_profile(k)? != Profile::Max.code() {
                return Err(mixing(
                    "the --sign key is a Standard key and the file is Max",
                ));
            }
            let (pass, kf) = entered_max_factors(
                spf,
                skf,
                false,
                &format!("Passphrase for {}: ", k.display()),
            )?;
            Some(
                step("Unlocking the key (Argon2id, 2 GiB)", || {
                    max::read_secret_key_file(k, factors(&pass, &kf))
                })
                .map_err(wrong_passphrase(k, true, kf.is_some()))?,
            )
        }
        None => None,
    };
    let new_factors = if password {
        Some(new_max_factors(
            pf,
            keyfile,
            false,
            generate,
            "a Max --password recipient",
        )?)
    } else {
        None
    };
    let params = PasswordParams::FLOOR;
    let mut recips: Vec<MaxRecipient<'_>> = pubs.iter().map(MaxRecipient::Public).collect();
    if let Some((pass, kf)) = &new_factors {
        recips.push(MaxRecipient::Password {
            factors: factors(pass, kf),
            params,
        });
    }
    let req = MaxEncryptRequest {
        recipients: recips,
        signer: signer.as_ref(),
        secret_key_file: false,
    };
    step("Encrypting", || max::encrypt_file(input, output, &req))?;
    ui.line(
        "encrypted",
        format!("{} -> {}", input.display(), output.display()),
    );
    ui.line("profile", "max");
    let mut who = Vec::new();
    if !pubs.is_empty() {
        who.push(format!(
            "{} public key{}",
            pubs.len(),
            if pubs.len() == 1 { "" } else { "s" }
        ));
    }
    if let Some((_, kf)) = &new_factors {
        who.push(format!(
            "1 passphrase{} (Argon2id {} MiB, {} passes -> PBKDF2-HMAC-SHA-512 {})",
            if kf.is_some() { " + key file" } else { "" },
            params.m_kib / 1024,
            params.t,
            group(params.pbkdf2_iterations as u64)
        ));
    }
    ui.line("recipients", who.join(", "));
    ui.line_marked(
        "signed",
        match &signer {
            Some(s) => format!("yes, {}", fingerprint_short(&s.public.fingerprint())),
            None => "no".into(),
        },
        &[("yes", GREEN)],
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn decrypt(
    ui: &Ui,
    identity: Option<&Path>,
    password: bool,
    input: &Path,
    output: Option<&Path>,
    signers: &[PathBuf],
    auto: bool,
    pf: Option<&Path>,
    keyfile: Option<&Path>,
    yubikey: bool,
) -> Res {
    let file_profile = max::peek_profile(input)?;
    let dest = match output {
        None => Destination::Dir(PathBuf::from(".")),
        Some(p) if p.is_dir() => Destination::Dir(p.to_path_buf()),
        Some(p) => Destination::File(p.to_path_buf()),
    };
    if file_profile == Profile::Max.code() {
        return decrypt_max(
            ui, identity, password, input, &dest, signers, auto, pf, keyfile, yubikey,
        );
    }
    if keyfile.is_some() {
        return Err(max_only("--keyfile"));
    }
    if yubikey {
        return Err(max_only("--yubikey"));
    }
    if let Some(k) = identity {
        if max::peek_profile(k)? == Profile::Max.code() {
            return Err(mixing("the -i key is a Max key and the file is Standard"));
        }
    }
    let mut sigs: Vec<PublicBundle> = Vec::new();
    for p in signers {
        match AnyPublic::read(p)? {
            AnyPublic::Max(_) => {
                return Err(mixing(
                    "the --signer key is a Max key and the file is Standard",
                ));
            }
            AnyPublic::Standard(s) => sigs.push(s),
        }
    }
    let signer_refs: Vec<&PublicBundle> = sigs.iter().collect();
    let (path, d) = match (identity, password) {
        (Some(k), false) => {
            let pass = read_passphrase(pf, &format!("Passphrase for {}: ", k.display()), false)?;
            let sb = step("Unlocking the key (PBKDF2)", || {
                payload::read_secret_key_file(k, pass.as_bytes())
            })
            .map_err(wrong_passphrase(k, false, false))?;
            step("Decrypting", || {
                payload::decrypt_file_signers(input, &dest, &Identity::Secret(&sb), &signer_refs)
            })
            .map_err(signer_error(auto))?
        }
        (None, true) => {
            let pass = read_passphrase(pf, "Passphrase: ", false)?;
            step("Decrypting", || {
                payload::decrypt_file_signers(
                    input,
                    &dest,
                    &Identity::Passphrase(pass.as_bytes()),
                    &signer_refs,
                )
            })
            .map_err(signer_error(auto))?
        }
        _ => {
            return Err(
                Error::Malformed("give exactly one of -i <key> or --password".into()).into(),
            );
        }
    };
    ui.line(
        "decrypted",
        format!("{} -> {}", input.display(), path.display()),
    );
    ui.line("size", format!("{} bytes", group(d.meta.size)));
    if let Some(fp) = d.signer_fingerprint {
        ui.line_marked(
            "signature",
            format!(
                "verified (ML-DSA-87 + ECDSA P-384), {}",
                fingerprint_short(&fp)
            ),
            &[("verified", GREEN)],
        );
        if let Some(i) = sigs.iter().position(|s| auto && s.fingerprint() == fp) {
            let sp = signers[i].display().to_string();
            ui.line_marked("signed by", &sp, &[(&sp, BLUE)]);
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn decrypt_max(
    ui: &Ui,
    identity: Option<&Path>,
    password: bool,
    input: &Path,
    dest: &Destination,
    signers: &[PathBuf],
    auto: bool,
    pf: Option<&Path>,
    keyfile: Option<&Path>,
    yubikey: bool,
) -> Res {
    let mut sigs: Vec<MaxPublic> = Vec::new();
    for p in signers {
        match AnyPublic::read(p)? {
            AnyPublic::Standard(_) => {
                return Err(mixing(
                    "the --signer key is a Standard key and the file is Max",
                ));
            }
            AnyPublic::Max(m) => sigs.push(m),
        }
    }
    let signer_refs: Vec<&MaxPublic> = sigs.iter().collect();
    let (path, d) = match (identity, password) {
        (Some(k), false) => {
            if max::peek_profile(k)? != Profile::Max.code() {
                return Err(mixing("the -i key is a Standard key and the file is Max"));
            }
            let (pass, kf) = entered_max_factors(
                pf,
                keyfile,
                yubikey,
                &format!("Passphrase for {}: ", k.display()),
            )?;
            let sk = step("Unlocking the key (Argon2id, 2 GiB)", || {
                max::read_secret_key_file(k, factors(&pass, &kf))
            })
            .map_err(wrong_passphrase(k, true, kf.is_some()))?;
            step("Decrypting", || {
                max::decrypt_file_signers(input, dest, &MaxIdentity::Secret(&sk), &signer_refs)
            })
            .map_err(signer_error(auto))?
        }
        (None, true) => {
            let (pass, kf) = entered_max_factors(pf, keyfile, yubikey, "Passphrase: ")?;
            let id = MaxIdentity::Password(factors(&pass, &kf));
            step("Decrypting", || {
                max::decrypt_file_signers(input, dest, &id, &signer_refs)
            })
            .map_err(signer_error(auto))?
        }
        _ => {
            return Err(
                Error::Malformed("give exactly one of -i <key> or --password".into()).into(),
            );
        }
    };
    ui.line(
        "decrypted",
        format!("{} -> {}", input.display(), path.display()),
    );
    ui.line("size", format!("{} bytes", group(d.meta.size)));
    if let Some(fp) = d.signer_fingerprint {
        ui.line_marked(
            "signature",
            format!(
                "verified (ML-DSA-87 + SLH-DSA-SHAKE-256s + ECDSA P-521), {}",
                fingerprint_short(&fp)
            ),
            &[("verified", GREEN)],
        );
        if let Some(i) = sigs.iter().position(|s| auto && s.fingerprint() == fp) {
            let sp = signers[i].display().to_string();
            ui.line_marked("signed by", &sp, &[(&sp, BLUE)]);
        }
    }
    Ok(())
}

fn inspect_max(ui: &Ui, file: &Path, json: bool) -> Res {
    let i = max::inspect(file)?;
    let h = &i.header;
    let stanzas: Vec<String> = h
        .stanzas
        .iter()
        .map(|s| match s {
            max::MaxStanza::Password {
                params, factors, ..
            } => format!(
                "{} [Argon2id m={} KiB t={} p={}, PBKDF2 {}, factors: passphrase{}{}]",
                s.type_name(),
                params.m_kib,
                params.t,
                params.p,
                params.pbkdf2_iterations,
                if factors & max::FACTOR_KEYFILE != 0 {
                    " + key file"
                } else {
                    ""
                },
                if factors & max::FACTOR_YUBIKEY != 0 {
                    " + YubiKey"
                } else {
                    ""
                }
            ),
            _ => s.type_name().to_string(),
        })
        .collect();
    if json {
        let list = stanzas
            .iter()
            .map(|s| format!("\"{s}\""))
            .collect::<Vec<_>>()
            .join(", ");
        println!(
            "{{\"format_version\": 1, \"profile\": \"max\", \"signed\": {}, \"secret_key_file\": {}, \"stanzas\": [{list}], \"chunk_size\": {}, \"chunks\": {}, \"stream_bytes\": {}, \"file_bytes\": {}}}",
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
    ui.line("profile", "max");
    ui.line(
        "algorithms",
        "ML-KEM-1024 + FrodoKEM-1344-SHAKE + Classic McEliece-8192128 + HQC-256 + ECDH P-521; HKDF-SHA-512 XOR KMAC256; XChaCha20 -> Serpent-256-CTR -> AES-256-GCM; HMAC-SHA-512 + KMAC256",
    );
    ui.line(
        "signed",
        if h.signed() {
            "yes (ML-DSA-87 + SLH-DSA-SHAKE-256s + ECDSA P-521; signer hidden until decryption)"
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
        format!(
            "{} bytes (metadata + contents + Padmé padding)",
            group(i.stream_len)
        ),
    );
    ui.line("file", format!("{} bytes", group(i.total_len)));
    Ok(())
}

fn inspect(ui: &Ui, file: &Path, json: bool) -> Res {
    if max::peek_profile(file)? == Profile::Max.code() {
        return inspect_max(ui, file, json);
    }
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
    let b = match AnyPublic::read(p)? {
        AnyPublic::Standard(b) => b,
        AnyPublic::Max(m) => {
            let fp = m.fingerprint();
            ui.line("fingerprint", fingerprint_hex(&fp));
            ui.line("short", fingerprint_short(&fp));
            ui.line(
                "profile",
                if m.signing.is_some() {
                    "max, signing"
                } else {
                    "max"
                },
            );
            return Ok(());
        }
    };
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keygen_answers_and_their_defaults() {
        // An empty answer (Enter) takes the default: max, no signing keys.
        assert!(matches!(profile_answer(""), Some(ProfileArg::Max)));
        for a in ["m", "max"] {
            assert!(matches!(profile_answer(a), Some(ProfileArg::Max)), "{a}");
        }
        for a in ["s", "std", "standard"] {
            assert!(
                matches!(profile_answer(a), Some(ProfileArg::Standard)),
                "{a}"
            );
        }
        for a in ["maximum", "x", "1"] {
            assert!(profile_answer(a).is_none(), "{a} is asked again");
        }
        assert_eq!(sign_answer(""), Some(false));
        assert_eq!(sign_answer("n"), Some(false));
        assert_eq!(sign_answer("no"), Some(false));
        assert_eq!(sign_answer("y"), Some(true));
        assert_eq!(sign_answer("yes"), Some(true));
        assert_eq!(sign_answer("sure"), None);
    }

    #[test]
    fn signing_keys_get_their_own_default_name() {
        assert_eq!(default_key_base(false), PathBuf::from("pqmax"));
        assert_eq!(default_key_base(true), PathBuf::from("pqmax-with-sig"));
    }

    #[test]
    fn passphrase_is_one_line_set_apart() {
        let max =
            "declared mumps defrost matador monogamy implosive plasma evacuee single enviable";
        let b = passphrase_block(max, false);
        assert_eq!(
            b,
            format!(
                "\nYour passphrase (shown once, stored nowhere):\n\n{max}\n\nWrite it down now. Type the words with single spaces.\n\n"
            )
        );
        // The passphrase line is exactly the passphrase: no indent, no extra spaces.
        assert!(b.lines().any(|l| l == max));
        // In colour the codes sit outside the words: green, bold, then reset.
        let c = passphrase_block(max, true);
        assert!(c.contains(&format!("\n\x1b[1;92m{max}\x1b[0m\n")));
        assert!(c.contains("\x1b[1;97mYour passphrase (shown once, stored nowhere):\x1b[0m"));
    }

    #[test]
    fn colour_marks_and_blocks_keep_the_text() {
        let strip = |s: &str| {
            let mut out = String::new();
            let mut esc = false;
            for ch in s.chars() {
                match (esc, ch) {
                    (false, '\x1b') => esc = true,
                    (true, 'm') => esc = false,
                    (true, _) => {}
                    (false, c) => out.push(c),
                }
            }
            out
        };
        let block = wrap(
            "  cause   ",
            "wrong passphrase for keys\\pqmax-with-sig.key and some more words to wrap",
            10,
        );
        let tinted = tint_block(true, &block, 10, YELLOW);
        assert_ne!(tinted, block);
        assert_eq!(strip(&tinted), block);
        assert!(tinted.starts_with("\x1b[90m  cause   \x1b[0m\x1b[93mwrong"));
        assert_eq!(tint_block(false, &block, 10, YELLOW), block);
        assert_eq!(paint(false, GREEN, "done"), "done");
        assert_eq!(paint(true, GREEN, "done"), "\x1b[92mdone\x1b[0m");
    }

    #[test]
    fn flags_answer_the_keygen_questions() {
        // The flags decide without a question (tests run without a console as well).
        let (p, s) = keygen_choices(Some(ProfileArg::Standard), true, false)
            .ok()
            .unwrap();
        assert!(matches!(p, ProfileArg::Standard) && s);
        let (p, s) = keygen_choices(Some(ProfileArg::Max), false, true)
            .ok()
            .unwrap();
        assert!(matches!(p, ProfileArg::Max) && !s);
    }
}
