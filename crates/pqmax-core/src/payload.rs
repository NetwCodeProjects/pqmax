//! Payload, file tag, signature block and safe output (SPEC §6.5–6.7, Standard).
//! Byte layout: FORMAT.md §6–§8.

use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aws_lc_rs::{aead, digest, hmac, signature};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::format::{self, FILE_KEY_LEN, FLAG_SECRET_KEY, FLAG_SIGNED, FileKeys, Header, Stanza};
use crate::keys::{ECDSA_P384_SIG_LEN, MLDSA87_SIG_LEN, PublicBundle, SecretBundle};
use crate::{CHUNK_CT_SIZE, CHUNK_SIZE, Error, Profile, Result, TAG_LEN};

pub const FILE_TAG_LEN: usize = 48;
pub const SIG_MESSAGE_LABEL: &[u8] = b"pqmax v1 sig";
pub const SIG_PLAIN_LEN: usize = 64 + MLDSA87_SIG_LEN + ECDSA_P384_SIG_LEN;
pub const SIG_BLOCK_LEN: usize = SIG_PLAIN_LEN + TAG_LEN;
pub const MAX_NAME_LEN: usize = 1024;
pub const META_NAME: u8 = 0x01;
pub const META_SIZE: u8 = 0x02;
pub const META_MTIME: u8 = 0x03;
/// Name stored in a secret-key file's metadata.
pub const SECRET_KEY_NAME: &str = "pqmax-secret-key";
/// Prefix of the temporary file decryption writes in the destination folder.
pub const TEMP_PREFIX: &str = ".pqmax-tmp-";

// ---------------------------------------------------------------------------
// Metadata record (FORMAT.md §6.1)

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Metadata {
    pub name: String,
    pub size: u64,
    pub mtime_secs: i64,
    pub mtime_nanos: u32,
}

impl Metadata {
    pub fn from_path(path: &Path) -> Result<Self> {
        let md = fs::metadata(path).map_err(Error::io(format!("reading {}", path.display())))?;
        if !md.is_file() {
            return Err(Error::Malformed(format!(
                "{} is not a regular file",
                path.display()
            )));
        }
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| Error::Metadata("input file name is not valid UTF-8".into()))?
            .to_string();
        let (mtime_secs, mtime_nanos) = match md
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        {
            Some(d) => (d.as_secs() as i64, d.subsec_nanos()),
            None => (0, 0),
        };
        let m = Metadata {
            name,
            size: md.len(),
            mtime_secs,
            mtime_nanos,
        };
        validate_name(&m.name)?;
        Ok(m)
    }

    /// u32 length ‖ (tag u8 ‖ len u16 ‖ value) for name, size, mtime, in that order.
    pub fn encode(&self) -> Vec<u8> {
        let mut fields = Vec::with_capacity(32 + self.name.len());
        fields.push(META_NAME);
        fields.extend((self.name.len() as u16).to_be_bytes());
        fields.extend(self.name.as_bytes());
        fields.push(META_SIZE);
        fields.extend(8u16.to_be_bytes());
        fields.extend(self.size.to_be_bytes());
        fields.push(META_MTIME);
        fields.extend(12u16.to_be_bytes());
        fields.extend(self.mtime_secs.to_be_bytes());
        fields.extend(self.mtime_nanos.to_be_bytes());
        let mut out = (fields.len() as u32).to_be_bytes().to_vec();
        out.extend(fields);
        out
    }

    /// Parses the record at the start of `b`; returns it and the bytes consumed.
    /// Exactly the three version-1 fields, in order; anything else is refused.
    pub fn parse(b: &[u8]) -> Result<(Self, usize)> {
        let bad = |m: &str| Error::Metadata(m.to_string());
        if b.len() < 4 {
            return Err(bad("record truncated"));
        }
        let len = u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize;
        if len > 3 + MAX_NAME_LEN + 3 + 8 + 3 + 12 || b.len() < 4 + len {
            return Err(bad("record length out of range"));
        }
        let rec = &b[4..4 + len];
        let mut at = 0usize;
        let mut field = |want: u8| -> Result<&[u8]> {
            if rec.len() < at + 3 {
                return Err(bad("field truncated"));
            }
            let tag = rec[at];
            let flen = u16::from_be_bytes([rec[at + 1], rec[at + 2]]) as usize;
            if tag != want {
                return Err(Error::Metadata(format!(
                    "unknown or out-of-order field {tag:#04x} (expected {want:#04x})"
                )));
            }
            if rec.len() < at + 3 + flen {
                return Err(bad("field truncated"));
            }
            let v = &rec[at + 3..at + 3 + flen];
            at += 3 + flen;
            Ok(v)
        };
        let name_b = field(META_NAME)?;
        if name_b.is_empty() || name_b.len() > MAX_NAME_LEN {
            return Err(bad("name length out of range"));
        }
        let name = std::str::from_utf8(name_b)
            .map_err(|_| bad("name is not UTF-8"))?
            .to_string();
        let size_b = field(META_SIZE)?;
        if size_b.len() != 8 {
            return Err(bad("size field length"));
        }
        let size = u64::from_be_bytes(size_b.try_into().map_err(|_| bad("size"))?);
        let mt = field(META_MTIME)?;
        if mt.len() != 12 {
            return Err(bad("mtime field length"));
        }
        let mtime_secs = i64::from_be_bytes(mt[..8].try_into().map_err(|_| bad("mtime"))?);
        let mtime_nanos = u32::from_be_bytes(mt[8..].try_into().map_err(|_| bad("mtime"))?);
        if mtime_nanos >= 1_000_000_000 {
            return Err(bad("mtime nanoseconds out of range"));
        }
        if at != rec.len() {
            return Err(bad("unknown trailing field"));
        }
        validate_name(&name)?;
        Ok((
            Metadata {
                name,
                size,
                mtime_secs,
                mtime_nanos,
            },
            4 + len,
        ))
    }

    pub(crate) fn mtime(&self) -> Option<SystemTime> {
        if self.mtime_secs < 0 {
            return None;
        }
        UNIX_EPOCH.checked_add(Duration::new(self.mtime_secs as u64, self.mtime_nanos))
    }
}

/// A restored name must be a plain Windows file name: no separators, no device
/// names, no control characters, no traversal (FORMAT.md §6.1).
pub fn validate_name(name: &str) -> Result<()> {
    let bad = |m: &str| Error::Metadata(format!("stored file name refused: {m}"));
    if name.is_empty() || name.len() > MAX_NAME_LEN {
        return Err(bad("length"));
    }
    if name == "." || name == ".." {
        return Err(bad("dot name"));
    }
    if name
        .chars()
        .any(|c| (c as u32) < 0x20 || c == '\u{7f}' || "<>:\"/\\|?*".contains(c))
    {
        return Err(bad("reserved or control character"));
    }
    if name.ends_with(' ') || name.ends_with('.') {
        return Err(bad("trailing space or dot"));
    }
    if name.starts_with(TEMP_PREFIX) {
        return Err(bad("temporary-file prefix"));
    }
    let stem = name
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end()
        .to_ascii_uppercase();
    let reserved = ["CON", "PRN", "AUX", "NUL"].contains(&stem.as_str())
        || ((stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.len() == 4
            && stem.as_bytes()[3].is_ascii_digit());
    if reserved {
        return Err(bad("Windows device name"));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Requests

/// Who can open a file.
pub enum RecipientSpec<'a> {
    Public(&'a PublicBundle),
    Passphrase {
        passphrase: &'a [u8],
        iterations: u32,
    },
}

/// What the decrypting side holds.
pub enum Identity<'a> {
    Secret(&'a SecretBundle),
    Passphrase(&'a [u8]),
}

pub struct EncryptRequest<'a> {
    pub recipients: Vec<RecipientSpec<'a>>,
    pub signer: Option<&'a SecretBundle>,
    pub secret_key_file: bool,
}

#[derive(Debug)]
pub struct Decrypted {
    pub meta: Metadata,
    pub signer_fingerprint: Option<[u8; 64]>,
}

/// Chunk nonce: 88-bit big-endian index ‖ 8-bit last-chunk flag (SPEC §6.5).
pub fn chunk_nonce(index: u64, last: bool) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[3..11].copy_from_slice(&index.to_be_bytes());
    n[11] = u8::from(last);
    n
}

/// Splits the bytes after the header into chunks. Returns (chunk count, last
/// chunk ciphertext length). Every chunk but the last is 65,552 bytes.
pub fn layout(header_len: u64, total_len: u64, signed: bool) -> Result<(u64, usize)> {
    let tail = FILE_TAG_LEN as u64 + if signed { SIG_BLOCK_LEN as u64 } else { 0 };
    let payload = total_len
        .checked_sub(header_len + tail)
        .ok_or(Error::Truncated)?;
    if payload < (TAG_LEN + 1) as u64 {
        return Err(Error::Truncated);
    }
    let full = CHUNK_CT_SIZE as u64;
    let n = payload.div_ceil(full);
    let last = payload - (n - 1) * full;
    if last < (TAG_LEN + 1) as u64 {
        // A chunk boundary followed by a stub that cannot hold a non-empty chunk.
        return Err(Error::Chunk(n - 1));
    }
    Ok((n, last as usize))
}

fn payload_key(keys: &FileKeys) -> Result<aead::LessSafeKey> {
    Ok(aead::LessSafeKey::new(
        aead::UnboundKey::new(&aead::AES_256_GCM, &keys.payload[..])
            .map_err(|_| Error::Crypto("payload key"))?,
    ))
}

fn sig_key(keys: &FileKeys) -> Result<aead::LessSafeKey> {
    Ok(aead::LessSafeKey::new(
        aead::UnboundKey::new(&aead::AES_256_GCM, &keys.sig_block[..])
            .map_err(|_| Error::Crypto("signature-block key"))?,
    ))
}

/// Signs `msg` with ML-DSA-87 (pure, empty context, hedged) and ECDSA P-384/SHA-384
/// (fixed r ‖ s encoding). Returns (ML-DSA-87 signature, ECDSA signature).
pub fn sign_message(signer: &SecretBundle, msg: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut ml = vec![0u8; MLDSA87_SIG_LEN];
    let used = signer
        .mldsa()?
        .sign(msg, &mut ml)
        .map_err(|_| Error::Crypto("ML-DSA-87 sign"))?;
    if used != MLDSA87_SIG_LEN {
        return Err(Error::Crypto("ML-DSA-87 signature length"));
    }
    let ec = signer
        .ecdsa()?
        .sign(&aws_lc_rs::rand::SystemRandom::new(), msg)
        .map_err(|_| Error::Crypto("ECDSA sign"))?;
    if ec.as_ref().len() != ECDSA_P384_SIG_LEN {
        return Err(Error::Crypto("ECDSA signature length"));
    }
    Ok((ml, ec.as_ref().to_vec()))
}

pub fn sig_message(header_hash: &[u8; 64], file_tag: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(SIG_MESSAGE_LABEL.len() + 64 + FILE_TAG_LEN);
    m.extend_from_slice(SIG_MESSAGE_LABEL);
    m.extend_from_slice(header_hash);
    m.extend_from_slice(file_tag);
    m
}

// ---------------------------------------------------------------------------
// Encryption

/// Encrypts `meta.size` bytes from `src`. The source must yield exactly that many.
pub fn encrypt_stream<R: Read, W: Write>(
    req: &EncryptRequest<'_>,
    meta: &Metadata,
    src: &mut R,
    out: &mut W,
) -> Result<Header> {
    crate::require_fips()?;
    if req.recipients.is_empty() {
        return Err(Error::Malformed("no recipients".into()));
    }
    if req.recipients.len() > format::MAX_STANZAS as usize {
        return Err(Error::Malformed(format!(
            "at most {} recipients",
            format::MAX_STANZAS
        )));
    }
    let passwords = req
        .recipients
        .iter()
        .filter(|r| matches!(r, RecipientSpec::Passphrase { .. }))
        .count();
    if passwords > format::MAX_PASSWORD_STANZAS {
        return Err(Error::KdfParams(format!(
            "{passwords} passphrase recipients; a file holds at most {} password stanzas",
            format::MAX_PASSWORD_STANZAS
        )));
    }
    validate_name(&meta.name)?;
    for r in &req.recipients {
        if let RecipientSpec::Public(p) = r {
            if p.profile != Profile::Standard {
                return Err(Error::Unsupported(
                    "mixing profiles: every recipient must be Standard".into(),
                ));
            }
        }
    }
    let mut fk = Zeroizing::new([0u8; FILE_KEY_LEN]);
    crate::random_fill(&mut fk[..])?;
    let mut file_salt = [0u8; 32];
    let mut payload_salt = [0u8; 32];
    crate::random_fill(&mut file_salt)?;
    crate::random_fill(&mut payload_salt)?;
    let mut stanzas: Vec<Stanza> = Vec::with_capacity(req.recipients.len());
    for r in &req.recipients {
        stanzas.push(match r {
            RecipientSpec::Public(p) => format::seal_pubkey_stanza(&fk, &file_salt, p)?,
            RecipientSpec::Passphrase {
                passphrase,
                iterations,
            } => format::seal_password_stanza(&fk, passphrase, *iterations)?,
        });
    }
    let mut flags = 0u8;
    if let Some(s) = req.signer {
        if s.signing.is_none() {
            return Err(Error::Signature(
                "the signing key pair has no signature keys (generate it with --sign)".into(),
            ));
        }
        flags |= FLAG_SIGNED;
    }
    if req.secret_key_file {
        flags |= FLAG_SECRET_KEY;
    }
    let keys = FileKeys::derive(&fk, &payload_salt)?;
    let mut raw = format::encode_header_body(
        Profile::Standard,
        flags,
        &file_salt,
        &payload_salt,
        &stanzas,
    );
    let mac = hmac::sign(&keys.header_mac_key(), &raw);
    raw.extend_from_slice(mac.as_ref());
    let header = format::parse_header(&mut Cursor::new(&raw))?; // re-read what we wrote
    let hh = header.hash();
    out.write_all(&raw).map_err(Error::io("writing header"))?;

    let meta_bytes = meta.encode();
    let total = meta_bytes.len() as u64 + meta.size;
    let n = total.div_ceil(CHUNK_SIZE as u64);
    let key = payload_key(&keys)?;
    let mut tag = hmac::Context::with_key(&hmac::Key::new(hmac::HMAC_SHA384, &keys.file_tag[..]));
    tag.update(&hh);
    let mut stream = Cursor::new(meta_bytes).chain(src.by_ref().take(meta.size));
    let mut buf = Zeroizing::new(vec![0u8; CHUNK_SIZE]);
    for i in 0..n {
        let len = (total - i * CHUNK_SIZE as u64).min(CHUNK_SIZE as u64) as usize;
        stream
            .read_exact(&mut buf[..len])
            .map_err(|e| match e.kind() {
                std::io::ErrorKind::UnexpectedEof => Error::Metadata(
                    "input ended before its recorded size (file changed while reading?)".into(),
                ),
                _ => Error::Io("reading input".into(), e),
            })?;
        let t = key
            .seal_in_place_separate_tag(
                aead::Nonce::assume_unique_for_key(chunk_nonce(i, i == n - 1)),
                aead::Aad::from(&hh[..]),
                &mut buf[..len],
            )
            .map_err(|_| Error::Crypto("AES-256-GCM seal"))?;
        out.write_all(&buf[..len])
            .map_err(Error::io("writing chunk"))?;
        out.write_all(t.as_ref())
            .map_err(Error::io("writing chunk"))?;
        tag.update(&buf[..len]);
        tag.update(t.as_ref());
    }
    let mut probe = [0u8; 1];
    if src.read(&mut probe).map_err(Error::io("reading input"))? != 0 {
        return Err(Error::Metadata(
            "input is longer than its recorded size (file changed while reading?)".into(),
        ));
    }
    let file_tag = tag.sign();
    out.write_all(file_tag.as_ref())
        .map_err(Error::io("writing file tag"))?;

    if let Some(signer) = req.signer {
        let msg = sig_message(&hh, file_tag.as_ref());
        let (ml, ec) = sign_message(signer, &msg)?;
        let mut block = Zeroizing::new(Vec::with_capacity(SIG_BLOCK_LEN));
        block.extend_from_slice(&signer.public.fingerprint());
        block.extend_from_slice(&ml);
        block.extend_from_slice(&ec);
        sig_key(&keys)?
            .seal_in_place_append_tag(
                aead::Nonce::assume_unique_for_key([0u8; 12]),
                aead::Aad::from(&hh[..]),
                &mut *block,
            )
            .map_err(|_| Error::Crypto("signature-block seal"))?;
        out.write_all(&block)
            .map_err(Error::io("writing signature block"))?;
    }
    out.flush().map_err(Error::io("writing output"))?;
    Ok(header)
}

// ---------------------------------------------------------------------------
// Decryption

/// Decrypts a whole file from `src` (`total_len` bytes) into `out`. Nothing in
/// `out` may be used unless this returns `Ok`: the caller commits it only then.
pub fn decrypt_stream<R: Read, W: Write>(
    src: &mut R,
    total_len: u64,
    identity: &Identity<'_>,
    signer: Option<&PublicBundle>,
    secret_key_file: bool,
    out: &mut W,
) -> Result<Decrypted> {
    decrypt_stream_signers(
        src,
        total_len,
        identity,
        signer.as_slice(),
        secret_key_file,
        out,
    )
}

/// [`decrypt_stream`] with any number of candidate signer keys: a signed file is
/// verified with the candidate whose fingerprint the signature block names, and
/// refused when none matches. An unsigned file must get no candidates.
pub fn decrypt_stream_signers<R: Read, W: Write>(
    src: &mut R,
    total_len: u64,
    identity: &Identity<'_>,
    signers: &[&PublicBundle],
    secret_key_file: bool,
    out: &mut W,
) -> Result<Decrypted> {
    crate::require_fips()?;
    let header = format::parse_header(src)?;
    if header.is_secret_key() && !secret_key_file {
        return Err(Error::Malformed(
            "this is a pqmax secret-key file; it is never decrypted to disk".into(),
        ));
    }
    if !header.is_secret_key() && secret_key_file {
        return Err(Error::Malformed("not a pqmax secret-key file".into()));
    }
    match (header.signed(), signers.is_empty()) {
        (true, true) => {
            return Err(Error::Signature(
                "the file is signed: pass the signer's public key (--signer <pub>) to verify it"
                    .into(),
            ));
        }
        (false, false) => {
            return Err(Error::Signature(
                "--signer was given but the file is not signed".into(),
            ));
        }
        (true, false) if signers.iter().any(|p| p.signing.is_none()) => {
            return Err(Error::Signature(
                "the --signer public key has no signature keys".into(),
            ));
        }
        _ => {}
    }
    let (n, last_len) = layout(header.raw.len() as u64, total_len, header.signed())?;
    let (_fk, keys) = format::recover_file_key(&header, identity)?;
    let hh = header.hash();
    let key = payload_key(&keys)?;
    let mut tag = hmac::Context::with_key(&hmac::Key::new(hmac::HMAC_SHA384, &keys.file_tag[..]));
    tag.update(&hh);
    let mut buf = Zeroizing::new(vec![0u8; CHUNK_CT_SIZE]);
    let mut meta: Option<Metadata> = None;
    let mut content_len: u64 = 0;
    for i in 0..n {
        let len = if i == n - 1 { last_len } else { CHUNK_CT_SIZE };
        src.read_exact(&mut buf[..len])
            .map_err(|e| match e.kind() {
                std::io::ErrorKind::UnexpectedEof => Error::Truncated,
                _ => Error::Io("reading input".into(), e),
            })?;
        tag.update(&buf[..len]);
        let pt = key
            .open_in_place(
                aead::Nonce::assume_unique_for_key(chunk_nonce(i, i == n - 1)),
                aead::Aad::from(&hh[..]),
                &mut buf[..len],
            )
            .map_err(|_| Error::Chunk(i))?;
        let data = if i == 0 {
            let (m, used) = Metadata::parse(pt)?;
            meta = Some(m);
            &pt[used..]
        } else {
            &pt[..]
        };
        content_len += data.len() as u64;
        out.write_all(data).map_err(Error::io("writing output"))?;
    }
    let mut stored = [0u8; FILE_TAG_LEN];
    src.read_exact(&mut stored).map_err(|_| Error::Truncated)?;
    let computed = tag.sign();
    if !bool::from(computed.as_ref().ct_eq(&stored[..])) {
        return Err(Error::FileTag);
    }
    let mut signer_fingerprint = None;
    if !signers.is_empty() {
        let mut block = Zeroizing::new(vec![0u8; SIG_BLOCK_LEN]);
        src.read_exact(&mut block).map_err(|_| Error::Truncated)?;
        let plain = sig_key(&keys)?
            .open_in_place(
                aead::Nonce::assume_unique_for_key([0u8; 12]),
                aead::Aad::from(&hh[..]),
                &mut block,
            )
            .map_err(|_| Error::Signature("signature block authentication failed".into()))?;
        let got: [u8; 64] = plain[..64]
            .try_into()
            .map_err(|_| Error::Crypto("fingerprint"))?;
        let p = match_signer(signers, &got, PublicBundle::fingerprint)?;
        let fp = p.fingerprint();
        let sp = p
            .signing
            .as_ref()
            .ok_or(Error::Signature("signer has no signature keys".into()))?;
        let msg = sig_message(&hh, &stored);
        let ml_ok = signature::UnparsedPublicKey::new(&signature::ML_DSA_87, &sp.mldsa_pk)
            .verify(&msg, &plain[64..64 + MLDSA87_SIG_LEN])
            .is_ok();
        let ec_ok =
            signature::UnparsedPublicKey::new(&signature::ECDSA_P384_SHA384_FIXED, &sp.ecdsa_pub)
                .verify(&msg, &plain[64 + MLDSA87_SIG_LEN..])
                .is_ok();
        if !(ml_ok && ec_ok) {
            return Err(Error::Signature(format!(
                "verification failed (ML-DSA-87 {}, ECDSA P-384 {})",
                ok(ml_ok),
                ok(ec_ok)
            )));
        }
        signer_fingerprint = Some(fp);
    }
    let mut probe = [0u8; 1];
    if src.read(&mut probe).map_err(Error::io("reading input"))? != 0 {
        return Err(Error::Malformed(
            "trailing data after the last element".into(),
        ));
    }
    let meta = meta.ok_or(Error::Metadata("missing".into()))?;
    if meta.size != content_len {
        return Err(Error::Metadata(format!(
            "content length {content_len} does not match the recorded size"
        )));
    }
    out.flush().map_err(Error::io("writing output"))?;
    Ok(Decrypted {
        meta,
        signer_fingerprint,
    })
}

/// The signer among `signers` whose fingerprint is `got` (fingerprints are public;
/// each comparison is constant-time anyway). None of them: a signature error that
/// names the actual signer, so nothing is verified against the wrong key.
pub(crate) fn match_signer<'a, P>(
    signers: &[&'a P],
    got: &[u8; 64],
    fingerprint: impl Fn(&P) -> [u8; 64],
) -> Result<&'a P> {
    signers
        .iter()
        .copied()
        .find(|p| bool::from(fingerprint(p)[..].ct_eq(&got[..])))
        .ok_or_else(|| {
            Error::Signature(format!(
                "signed by {}, not by {}",
                crate::keys::fingerprint_short(got),
                if signers.len() == 1 {
                    "the supplied signer key"
                } else {
                    "any of the supplied signer keys"
                }
            ))
        })
}

fn ok(b: bool) -> &'static str {
    if b { "ok" } else { "FAILED" }
}

// ---------------------------------------------------------------------------
// Safe output: hidden temp file in the destination folder, committed only after
// every check passed (SPEC §6.7). On Windows the temp file is opened with
// FILE_FLAG_DELETE_ON_CLOSE, so the OS removes it when the handle closes for any
// reason (error, Ctrl+C, process kill). Commit adds the final name as a hard link
// before the handle closes.

pub struct SafeOutput {
    writer: Option<BufWriter<File>>,
    temp: PathBuf,
}

#[cfg(windows)]
fn open_temp(path: &Path) -> std::io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_FLAG_DELETE_ON_CLOSE: u32 = 0x0400_0000;
    const FILE_SHARE_READ_WRITE_DELETE: u32 = 0x1 | 0x2 | 0x4;
    fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .share_mode(FILE_SHARE_READ_WRITE_DELETE)
        .custom_flags(FILE_FLAG_DELETE_ON_CLOSE)
        .open(path)
}

#[cfg(not(windows))]
fn open_temp(path: &Path) -> std::io::Result<File> {
    fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(path)
}

impl SafeOutput {
    pub fn create(dir: &Path) -> Result<Self> {
        let mut r = [0u8; 8];
        crate::random_fill(&mut r)?;
        let temp = dir.join(format!("{TEMP_PREFIX}{}", crate::hex(&r)));
        let file = open_temp(&temp).map_err(Error::io(format!(
            "creating temporary file in {}",
            dir.display()
        )))?;
        Ok(SafeOutput {
            writer: Some(BufWriter::with_capacity(1 << 20, file)),
            temp,
        })
    }

    pub fn temp_path(&self) -> &Path {
        &self.temp
    }

    /// Makes the output visible under `final_path`. Refuses to replace a file.
    pub fn commit(mut self, final_path: &Path, mtime: Option<SystemTime>) -> Result<()> {
        if fs::symlink_metadata(final_path).is_ok() {
            return Err(Error::OutputExists(final_path.to_path_buf()));
        }
        let writer = self
            .writer
            .take()
            .ok_or(Error::Crypto("output already committed"))?;
        let file = writer
            .into_inner()
            .map_err(|e| Error::Io("writing output".into(), e.into_error()))?;
        if let Some(t) = mtime {
            let _ = file.set_modified(t);
        }
        file.sync_all().map_err(Error::io("flushing output"))?;
        #[cfg(windows)]
        {
            fs::hard_link(&self.temp, final_path).map_err(|e| {
                if e.kind() == std::io::ErrorKind::AlreadyExists {
                    Error::OutputExists(final_path.to_path_buf())
                } else {
                    Error::Io(format!("creating {}", final_path.display()), e)
                }
            })?;
            drop(file); // closes the handle: the OS deletes the temp name, the final link stays
        }
        #[cfg(not(windows))]
        {
            drop(file);
            fs::hard_link(&self.temp, final_path)
                .map_err(Error::io(format!("creating {}", final_path.display())))?;
            let _ = fs::remove_file(&self.temp);
        }
        Ok(())
    }
}

impl Write for SafeOutput {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.writer
            .as_mut()
            .ok_or_else(|| std::io::Error::other("committed"))?
            .write(b)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.writer
            .as_mut()
            .ok_or_else(|| std::io::Error::other("committed"))?
            .flush()
    }
}

impl Drop for SafeOutput {
    fn drop(&mut self) {
        if let Some(w) = self.writer.take() {
            drop(w);
            #[cfg(not(windows))]
            let _ = fs::remove_file(&self.temp);
        }
    }
}

pub(crate) fn parent_dir(p: &Path) -> PathBuf {
    match p.parent() {
        Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

// ---------------------------------------------------------------------------
// File-level operations

pub enum Destination {
    /// Restore the stored name inside this folder.
    Dir(PathBuf),
    /// Write exactly this path.
    File(PathBuf),
}

pub fn encrypt_file(input: &Path, output: &Path, req: &EncryptRequest<'_>) -> Result<Header> {
    if fs::symlink_metadata(output).is_ok() {
        return Err(Error::OutputExists(output.to_path_buf()));
    }
    let meta = Metadata::from_path(input)?;
    let mut src = BufReader::with_capacity(
        1 << 20,
        File::open(input).map_err(Error::io(format!("opening {}", input.display())))?,
    );
    let mut out = SafeOutput::create(&parent_dir(output))?;
    let header = encrypt_stream(req, &meta, &mut src, &mut out)?;
    out.commit(output, None)?;
    Ok(header)
}

pub fn decrypt_file(
    input: &Path,
    dest: &Destination,
    identity: &Identity<'_>,
    signer: Option<&PublicBundle>,
) -> Result<(PathBuf, Decrypted)> {
    decrypt_file_signers(input, dest, identity, signer.as_slice())
}

/// [`decrypt_file`] with any number of candidate signer keys ([`decrypt_stream_signers`]).
pub fn decrypt_file_signers(
    input: &Path,
    dest: &Destination,
    identity: &Identity<'_>,
    signers: &[&PublicBundle],
) -> Result<(PathBuf, Decrypted)> {
    let f = File::open(input).map_err(Error::io(format!("opening {}", input.display())))?;
    let total = f.metadata().map_err(Error::io("reading input size"))?.len();
    let mut src = BufReader::with_capacity(1 << 20, f);
    let dir = match dest {
        Destination::Dir(d) => d.clone(),
        Destination::File(p) => {
            if fs::symlink_metadata(p).is_ok() {
                return Err(Error::OutputExists(p.clone()));
            }
            parent_dir(p)
        }
    };
    let mut out = SafeOutput::create(&dir)?;
    let d = decrypt_stream_signers(&mut src, total, identity, signers, false, &mut out)?;
    let final_path = match dest {
        Destination::Dir(d2) => d2.join(&d.meta.name),
        Destination::File(p) => p.clone(),
    };
    out.commit(&final_path, d.meta.mtime())?;
    Ok((final_path, d))
}

/// Writes a secret-key file: the secret bundle encrypted to one password stanza.
pub fn write_secret_key_file(
    path: &Path,
    key: &SecretBundle,
    passphrase: &[u8],
    iterations: u32,
) -> Result<()> {
    let bytes = key.to_bytes();
    let meta = Metadata {
        name: SECRET_KEY_NAME.into(),
        size: bytes.len() as u64,
        mtime_secs: 0,
        mtime_nanos: 0,
    };
    let req = EncryptRequest {
        recipients: vec![RecipientSpec::Passphrase {
            passphrase,
            iterations,
        }],
        signer: None,
        secret_key_file: true,
    };
    let mut out = SafeOutput::create(&parent_dir(path))?;
    encrypt_stream(&req, &meta, &mut &bytes[..], &mut out)?;
    out.commit(path, None)
}

/// Opens a secret-key file in memory; the secret bundle never touches disk.
pub fn read_secret_key_file(path: &Path, passphrase: &[u8]) -> Result<SecretBundle> {
    let data = fs::read(path).map_err(Error::io(format!("reading {}", path.display())))?;
    let mut plain = Zeroizing::new(Vec::with_capacity(64 * 1024));
    let d = decrypt_stream(
        &mut &data[..],
        data.len() as u64,
        &Identity::Passphrase(passphrase),
        None,
        true,
        &mut *plain,
    )?;
    if d.meta.name != SECRET_KEY_NAME {
        return Err(Error::Malformed("secret-key file name field".into()));
    }
    SecretBundle::from_bytes(&plain)
}

pub fn read_public_key_file(path: &Path) -> Result<PublicBundle> {
    let meta = fs::metadata(path).map_err(Error::io(format!("reading {}", path.display())))?;
    if meta.len() > 64 * 1024 {
        return Err(Error::Malformed("public key file is too large".into()));
    }
    PublicBundle::from_bytes(
        &fs::read(path).map_err(Error::io(format!("reading {}", path.display())))?,
    )
}

/// Measures PBKDF2-HMAC-SHA-384 here and returns an iteration count that takes
/// at least `target` (SPEC §3: ≥ 1 s), clamped to [floor, ceiling].
pub fn calibrate_iterations(target: Duration) -> Result<(u32, Duration)> {
    let probe = 200_000u32;
    let salt = [0x5au8; 32];
    let start = Instant::now();
    let _ = format::password_key_unchecked(b"calibration passphrase", &salt, probe);
    let el = start.elapsed().max(Duration::from_micros(1));
    let per = el.as_secs_f64() / probe as f64;
    let want = (target.as_secs_f64() / per * 1.10).ceil();
    let n = want.clamp(
        crate::PBKDF2_MIN_ITERATIONS as f64,
        crate::PBKDF2_MAX_ITERATIONS as f64,
    ) as u32;
    let n = n
        .div_ceil(1000)
        .saturating_mul(1000)
        .min(crate::PBKDF2_MAX_ITERATIONS);
    Ok((n, el))
}

/// Header-only view for `inspect`. Never derives a key.
pub struct Inspection {
    pub header: Header,
    pub total_len: u64,
    pub chunks: u64,
    pub stream_len: u64,
}

pub fn inspect(path: &Path) -> Result<Inspection> {
    let f = File::open(path).map_err(Error::io(format!("opening {}", path.display())))?;
    let total_len = f.metadata().map_err(Error::io("reading size"))?.len();
    let header = format::parse_header(&mut BufReader::new(f))?;
    let (chunks, last) = layout(header.raw.len() as u64, total_len, header.signed())?;
    let stream_len = (chunks - 1) * CHUNK_SIZE as u64 + (last - TAG_LEN) as u64;
    Ok(Inspection {
        header,
        total_len,
        chunks,
        stream_len,
    })
}

/// SHA-512 of a byte string (helper for tests and tools).
pub fn sha512(b: &[u8]) -> [u8; 64] {
    let mut h = [0u8; 64];
    h.copy_from_slice(digest::digest(&digest::SHA512, b).as_ref());
    h
}
