//! Key detection in the `keys` folder (docs/plans/key-detection.md).
//!
//! Only `.\keys` is read, never its subfolders and never the folder of the file
//! being encrypted or decrypted: a key that arrives next to a file must not be
//! picked up. This module only lists what is there; asking and printing are in
//! main.rs, so every key that is used is shown with its path.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use pqmax_core::keys::fingerprint_short;
use pqmax_core::max::{self, AnyPublic};
use pqmax_core::{Error, Profile};

/// The folder keys are detected in, relative to the current folder.
pub const KEYS_DIR: &str = "keys";

/// A public key found in the keys folder.
pub struct PubKey {
    pub path: PathBuf,
    pub key: AnyPublic,
}

impl PubKey {
    pub fn profile(&self) -> Profile {
        self.key.profile()
    }
    /// The key holds signature-verification keys (made with `keygen --sign`).
    pub fn can_sign(&self) -> bool {
        match &self.key {
            AnyPublic::Standard(p) => p.signing.is_some(),
            AnyPublic::Max(p) => p.signing.is_some(),
        }
    }
    /// `max, signing, 7303 c162 …`.
    pub fn details(&self) -> String {
        format!(
            "{}{}, {}",
            self.profile().name(),
            if self.can_sign() { ", signing" } else { "" },
            fingerprint_short(&self.key.fingerprint())
        )
    }
    /// `keys\name.pub (max, signing, 7303 c162 …)`, for numbered lists.
    pub fn describe(&self) -> String {
        format!("{} ({})", self.path.display(), self.details())
    }
}

/// A secret key found in the keys folder. Its contents stay locked until the
/// passphrase; whether it can sign is read from the same-named `.pub`, if any.
pub struct SecretKey {
    pub path: PathBuf,
    pub profile: Profile,
    pub can_sign: Option<bool>,
}

impl SecretKey {
    pub fn describe(&self) -> String {
        format!(
            "{} ({}{})",
            self.path.display(),
            self.profile.name(),
            match self.can_sign {
                Some(true) => ", signing",
                _ => "",
            }
        )
    }
}

/// What the keys folder holds, in file-name order.
#[derive(Default)]
pub struct Found {
    pub public: Vec<PubKey>,
    pub secret: Vec<SecretKey>,
    /// Files that look like keys but could not be read, with the reason.
    pub skipped: Vec<(PathBuf, String)>,
}

pub fn profile_of(code: u8) -> Option<Profile> {
    [Profile::Standard, Profile::Max]
        .into_iter()
        .find(|p| p.code() == code)
}

/// Lists the `.pub` and `.key` files directly in `dir`. A missing folder is not
/// an error (nothing found). Links and anything that is not a regular file are
/// skipped, so a key can only be detected where it actually lies.
pub fn scan(dir: &Path) -> Result<Found, Error> {
    let mut found = Found::default();
    match fs::symlink_metadata(dir) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(found),
        Err(e) => return Err(Error::Io(format!("reading {}", dir.display()), e)),
        Ok(m) if !m.is_dir() => {
            found
                .skipped
                .push((dir.to_path_buf(), "not a folder".into()));
            return Ok(found);
        }
        Ok(_) => {}
    }
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|e| Error::Io(format!("reading {}", dir.display()), e))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .collect();
    entries.sort();
    for path in entries {
        let ext = path
            .extension()
            .map(|e| e.to_string_lossy().to_ascii_lowercase());
        let is_pub = ext.as_deref() == Some("pub");
        let is_key = ext.as_deref() == Some("key");
        if !is_pub && !is_key {
            continue;
        }
        match fs::symlink_metadata(&path) {
            Ok(m) if m.is_file() => {}
            _ => {
                found
                    .skipped
                    .push((path, "not a regular file (links are not followed)".into()));
                continue;
            }
        }
        if is_pub {
            match AnyPublic::read(&path) {
                Ok(key) => found.public.push(PubKey { path, key }),
                Err(e) => found.skipped.push((path, e.to_string())),
            }
        } else {
            match max::peek_profile(&path).map(profile_of) {
                Ok(Some(profile)) => found.secret.push(SecretKey {
                    path,
                    profile,
                    can_sign: None,
                }),
                Ok(None) => found.skipped.push((path, "not a pqmax secret key".into())),
                Err(e) => found.skipped.push((path, e.to_string())),
            }
        }
    }
    for s in &mut found.secret {
        let stem = s.path.file_stem().map(|x| x.to_ascii_lowercase());
        s.can_sign = found
            .public
            .iter()
            .find(|p| {
                p.path.file_stem().map(|x| x.to_ascii_lowercase()) == stem
                    && p.profile() == s.profile
            })
            .map(PubKey::can_sign);
    }
    Ok(found)
}
