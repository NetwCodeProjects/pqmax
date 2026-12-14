//! liboqs algorithms used by the Max profile (oqs 0.11.0 @ 7f4f8a7, liboqs
//! 2966c35 + slhdsa-c PR #52): FrodoKEM-1344-SHAKE (salted), Classic
//! McEliece-8192128 (non-f), HQC-5 (HQC-256) and SLH-DSA-SHAKE-256s.
//!
//! Every buffer that crosses the liboqs boundary is allocated by Rust: the
//! safe `oqs` API sizes a `Vec`, liboqs fills it, and `into_vec` hands it back.
//! Secrets are moved straight into `Zeroizing`. Lengths are fixed here
//! (FORMAT.md §12) and checked against liboqs at run time.
//!
//! HQC: see docs/HQC-CVE-REVIEW.md. The HQC gate is open (owner decision
//! pending); HQC keeps its slot in the format and code, nothing ships with it.

use std::sync::Once;

use oqs::{kem, sig};
use zeroize::Zeroizing;

use crate::{Error, Result};

pub const FRODO_PK_LEN: usize = 21_520;
pub const FRODO_SK_LEN: usize = 43_088;
pub const FRODO_CT_LEN: usize = 21_696;
pub const MCE_PK_LEN: usize = 1_357_824;
pub const MCE_SK_LEN: usize = 14_120;
pub const MCE_CT_LEN: usize = 208;
pub const HQC_PK_LEN: usize = 7_237;
pub const HQC_SK_LEN: usize = 7_333;
pub const HQC_CT_LEN: usize = 14_421;
pub const KEM_SS_LEN: usize = 32;
pub const SLH_PK_LEN: usize = 64;
pub const SLH_SK_LEN: usize = 128;
/// FIPS 205 Table 2, SLH-DSA-SHAKE-256s. Checked before every verify (M1 rule;
/// liboqs #2587 / GHSA-4v62-6gqr-8xw7 is not in 2966c35).
pub const SLH_SIG_LEN: usize = 29_792;

static INIT: Once = Once::new();

fn init() {
    INIT.call_once(oqs::init);
}

/// The three extra KEMs of the Max profile, in their fixed IKM order after ML-KEM.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExtraKem {
    FrodoKem1344Shake,
    ClassicMcEliece8192128,
    Hqc256,
}

impl ExtraKem {
    pub const ALL: [ExtraKem; 3] = [
        ExtraKem::FrodoKem1344Shake,
        ExtraKem::ClassicMcEliece8192128,
        ExtraKem::Hqc256,
    ];

    fn alg(self) -> kem::Algorithm {
        match self {
            ExtraKem::FrodoKem1344Shake => kem::Algorithm::FrodoKem1344Shake,
            ExtraKem::ClassicMcEliece8192128 => kem::Algorithm::ClassicMcEliece8192128,
            ExtraKem::Hqc256 => kem::Algorithm::Hqc5,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            ExtraKem::FrodoKem1344Shake => "FrodoKEM-1344-SHAKE",
            ExtraKem::ClassicMcEliece8192128 => "Classic McEliece-8192128",
            ExtraKem::Hqc256 => "HQC-256",
        }
    }

    /// (public key, secret key, ciphertext) lengths.
    pub fn lengths(self) -> (usize, usize, usize) {
        match self {
            ExtraKem::FrodoKem1344Shake => (FRODO_PK_LEN, FRODO_SK_LEN, FRODO_CT_LEN),
            ExtraKem::ClassicMcEliece8192128 => (MCE_PK_LEN, MCE_SK_LEN, MCE_CT_LEN),
            ExtraKem::Hqc256 => (HQC_PK_LEN, HQC_SK_LEN, HQC_CT_LEN),
        }
    }

    fn kem(self) -> Result<kem::Kem> {
        init();
        let k = kem::Kem::new(self.alg()).map_err(|_| Error::Crypto("liboqs KEM not enabled"))?;
        let (pk, sk, ct) = self.lengths();
        if k.length_public_key() != pk
            || k.length_secret_key() != sk
            || k.length_ciphertext() != ct
            || k.length_shared_secret() != KEM_SS_LEN
        {
            return Err(Error::Crypto("liboqs KEM lengths differ from FORMAT.md"));
        }
        Ok(k)
    }

    pub fn keypair(self) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
        let k = self.kem()?;
        let (pk, sk) = k.keypair().map_err(|_| Error::Crypto("liboqs keypair"))?;
        Ok((pk.into_vec(), Zeroizing::new(sk.into_vec())))
    }

    /// Returns (ciphertext, shared secret). A public key of the wrong length is refused.
    pub fn encapsulate(self, pk: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
        let k = self.kem()?;
        let pkr = k
            .public_key_from_bytes(pk)
            .ok_or_else(|| Error::BadKey(format!("{} public key length", self.name())))?;
        let (ct, ss) = k
            .encapsulate(pkr)
            .map_err(|_| Error::BadKey(format!("{} encapsulation failed", self.name())))?;
        Ok((ct.into_vec(), Zeroizing::new(ss.into_vec())))
    }

    /// Implicit rejection: a wrong ciphertext yields an unrelated secret, not an error.
    pub fn decapsulate(self, sk: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let k = self.kem()?;
        let skr = k
            .secret_key_from_bytes(sk)
            .ok_or(Error::Crypto("liboqs secret key length"))?;
        let ctr = k
            .ciphertext_from_bytes(ct)
            .ok_or(Error::Crypto("liboqs ciphertext length"))?;
        let ss = k
            .decapsulate(skr, ctr)
            .map_err(|_| Error::Crypto("liboqs decapsulation"))?;
        Ok(Zeroizing::new(ss.into_vec()))
    }
}

fn slh() -> Result<sig::Sig> {
    init();
    let s = sig::Sig::new(sig::Algorithm::SlhDsaPureShake256s)
        .map_err(|_| Error::Crypto("liboqs SLH-DSA not enabled"))?;
    if s.length_public_key() != SLH_PK_LEN
        || s.length_secret_key() != SLH_SK_LEN
        || s.length_signature() != SLH_SIG_LEN
    {
        return Err(Error::Crypto(
            "liboqs SLH-DSA lengths differ from FORMAT.md",
        ));
    }
    Ok(s)
}

pub fn slh_keypair() -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    let s = slh()?;
    let (pk, sk) = s.keypair().map_err(|_| Error::Crypto("SLH-DSA keypair"))?;
    Ok((pk.into_vec(), Zeroizing::new(sk.into_vec())))
}

/// SLH-DSA-SHAKE-256s, pure, empty context (FIPS 205 §10.2.1).
pub fn slh_sign(sk: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
    let s = slh()?;
    let skr = s
        .secret_key_from_bytes(sk)
        .ok_or(Error::Crypto("SLH-DSA secret key length"))?;
    let sg = s
        .sign(msg, skr)
        .map_err(|_| Error::Crypto("SLH-DSA sign"))?
        .into_vec();
    if sg.len() != SLH_SIG_LEN {
        return Err(Error::Crypto("SLH-DSA signature length"));
    }
    Ok(sg)
}

/// Verifies; a signature that is not exactly 29,792 bytes is refused before
/// liboqs sees it (the length gate).
pub fn slh_verify(pk: &[u8], msg: &[u8], signature: &[u8]) -> bool {
    if signature.len() != SLH_SIG_LEN || pk.len() != SLH_PK_LEN {
        return false;
    }
    let Ok(s) = slh() else { return false };
    let (Some(pkr), Some(sgr)) = (
        s.public_key_from_bytes(pk),
        s.signature_from_bytes(signature),
    ) else {
        return false;
    };
    s.verify(msg, sgr, pkr).is_ok()
}

/// Rebuilds the public key from an SLH-DSA secret key (FIPS 205 §9.1: the last
/// n·2 = 64 bytes of SK are PK.seed ‖ PK.root).
pub fn slh_public_from_secret(sk: &[u8]) -> Option<&[u8]> {
    (sk.len() == SLH_SK_LEN).then(|| &sk[SLH_SK_LEN - SLH_PK_LEN..])
}
