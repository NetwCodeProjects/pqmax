//! Cross-implementation checks. These are not known-answer tests.
//!
//! - ML-KEM-1024 (SPEC §9.2, R24): keys from each of aws-lc-rs, liboqs and
//!   RustCrypto ml-kem; encapsulate with each library; decapsulate with the
//!   key owner. 3 x 3 pairs, fresh random keys every round.
//! - PBKDF2-HMAC-SHA-384/512: aws-lc-rs vs RustCrypto `pbkdf2` on boundary and
//!   random inputs (no official NIST/IETF vectors exist for these hashes; the
//!   KAT is recorded as missing in kat-summary.md).
#![forbid(unsafe_code)]
#![allow(deprecated)]

use std::num::NonZeroU32;

use aws_lc_rs::{kem, pbkdf2, rand};
use ml_kem::array::Array;
use ml_kem::{
    Decapsulate, DecapsulationKey, EncapsulationKey, ExpandedKeyEncoding, KeyExport, MlKem1024,
};
use pqmax_kat::Tally;

const ROUNDS: usize = 50;
const ANCHOR: &str = "acvp/ML-KEM-encapDecap-FIPS203/internalProjection.json";

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    rand::fill(&mut b).expect("rng");
    b
}

/// A key pair held by one library: encapsulation key bytes plus a decapsulator.
enum Owner {
    AwsLc(kem::DecapsulationKey<kem::AlgorithmId>),
    Oqs(oqs::kem::SecretKey),
    RustCrypto(DecapsulationKey<MlKem1024>),
}

const LIBS: [&str; 3] = ["aws-lc-rs", "liboqs", "ml-kem"];

fn keygen(lib: usize, oqs_kem: &oqs::kem::Kem) -> (Vec<u8>, Owner) {
    match lib {
        0 => {
            let dk = kem::DecapsulationKey::generate(&kem::ML_KEM_1024).expect("keygen");
            let ek = dk
                .encapsulation_key()
                .expect("ek")
                .key_bytes()
                .expect("ek bytes")
                .as_ref()
                .to_vec();
            (ek, Owner::AwsLc(dk))
        }
        1 => {
            let (pk, sk) = oqs_kem.keypair().expect("keygen");
            (pk.as_ref().to_vec(), Owner::Oqs(sk))
        }
        _ => {
            let dk = DecapsulationKey::<MlKem1024>::from_seed(Array::from(random::<64>()));
            (
                dk.encapsulation_key().to_bytes().to_vec(),
                Owner::RustCrypto(dk),
            )
        }
    }
}

fn encaps(lib: usize, ek: &[u8], oqs_kem: &oqs::kem::Kem) -> (Vec<u8>, Vec<u8>) {
    match lib {
        0 => {
            let ek = kem::EncapsulationKey::new(&kem::ML_KEM_1024, ek).expect("ek");
            let (ct, ss) = ek.encapsulate().expect("encaps");
            (ct.as_ref().to_vec(), ss.as_ref().to_vec())
        }
        1 => {
            let (ct, ss) = oqs_kem
                .encapsulate(oqs_kem.public_key_from_bytes(ek).expect("ek"))
                .expect("encaps");
            (ct.as_ref().to_vec(), ss.as_ref().to_vec())
        }
        _ => {
            let ek = EncapsulationKey::<MlKem1024>::new(&Array::try_from(ek).expect("ek length"))
                .expect("ek");
            let (ct, ss) = ek.encapsulate_deterministic(&Array::from(random::<32>()));
            (ct.to_vec(), ss.to_vec())
        }
    }
}

fn decaps(owner: &Owner, ct: &[u8], oqs_kem: &oqs::kem::Kem) -> Vec<u8> {
    match owner {
        Owner::AwsLc(dk) => dk
            .decapsulate(kem::Ciphertext::from(ct))
            .expect("decaps")
            .as_ref()
            .to_vec(),
        Owner::Oqs(sk) => oqs_kem
            .decapsulate(sk, oqs_kem.ciphertext_from_bytes(ct).expect("ct"))
            .expect("decaps")
            .as_ref()
            .to_vec(),
        Owner::RustCrypto(dk) => dk
            .decapsulate(&Array::try_from(ct).expect("ct length"))
            .to_vec(),
    }
}

#[test]
fn ml_kem_1024_three_way() {
    aws_lc_rs::try_fips_mode().expect("FIPS mode");
    oqs::init();
    let oqs_kem = oqs::kem::Kem::new(oqs::kem::Algorithm::MlKem1024).expect("liboqs ML-KEM-1024");
    for (k, key_lib) in LIBS.iter().enumerate() {
        for (e, enc_lib) in LIBS.iter().enumerate() {
            let mut tally = Tally::new(
                "ML-KEM-1024",
                &format!("keys {key_lib} / encaps {enc_lib} / decaps {key_lib}"),
                "cross-implementation (R24, not a KAT)",
                ANCHOR,
            );
            for round in 0..ROUNDS {
                let (ek, owner) = keygen(k, &oqs_kem);
                let (ct, ss) = encaps(e, &ek, &oqs_kem);
                let ok = ss.len() == 32 && decaps(&owner, &ct, &oqs_kem) == ss;
                tally.check(format!("round {round}"), ok, || {
                    "shared secrets differ".into()
                });
            }
            tally.finish();
        }
    }
    // Expanded decapsulation keys are interchangeable too: an aws-lc-rs/liboqs
    // dk (FIPS 203 encoding) imported into RustCrypto decapsulates the same.
    let mut tally = Tally::new(
        "ML-KEM-1024",
        "liboqs dk -> ml-kem / aws-lc-rs",
        "dk encoding interchange (not a KAT)",
        ANCHOR,
    );
    for round in 0..ROUNDS {
        let (pk, sk) = oqs_kem.keypair().expect("keygen");
        let (ct, ss) = oqs_kem.encapsulate(&pk).expect("encaps");
        let rc = DecapsulationKey::<MlKem1024>::from_expanded_bytes(
            &Array::try_from(sk.as_ref()).expect("dk length"),
        )
        .expect("dk");
        let aws = kem::DecapsulationKey::new(&kem::ML_KEM_1024, sk.as_ref()).expect("dk");
        let ok = rc
            .decapsulate(&Array::try_from(ct.as_ref()).expect("ct"))
            .as_slice()
            == ss.as_ref()
            && aws
                .decapsulate(kem::Ciphertext::from(ct.as_ref()))
                .expect("decaps")
                .as_ref()
                == ss.as_ref();
        tally.check(format!("round {round}"), ok, || "dk import mismatch".into());
    }
    tally.finish();
}

#[test]
fn pbkdf2_sha384_sha512_cross_check() {
    aws_lc_rs::try_fips_mode().expect("FIPS mode");
    // Boundary sizes around the SHA-384/512 block (128) and output (48/64) sizes.
    let pw_lens = [0usize, 1, 20, 64, 127, 128, 129, 200];
    let salt_lens = [0usize, 1, 16, 32, 128, 129];
    let out_lens = [1usize, 32, 48, 63, 64, 65, 96, 128, 129, 200];
    let iters = [1u32, 2, 3, 1000];
    for (name, aws_alg, bits) in [
        ("PBKDF2-HMAC-SHA-384", pbkdf2::PBKDF2_HMAC_SHA384, 384),
        ("PBKDF2-HMAC-SHA-512", pbkdf2::PBKDF2_HMAC_SHA512, 512),
    ] {
        let mut tally = Tally::new(
            name,
            "aws-lc-rs vs pbkdf2 0.13.0 + sha2 0.11.3",
            "cross-implementation on random and boundary inputs (not a KAT; the file column only anchors the result line, no vectors are read from it)",
            "ietf/rfc7914.txt",
        );
        let mut cases: Vec<(Vec<u8>, Vec<u8>, u32, usize)> = Vec::new();
        for &p in &pw_lens {
            for &s in &salt_lens {
                for &o in &out_lens {
                    let it = iters[(p + s + o) % iters.len()];
                    cases.push((
                        (0..p).map(|i| i as u8 ^ 0x5a).collect(),
                        (0..s).map(|i| (i * 7) as u8).collect(),
                        it,
                        o,
                    ));
                }
            }
        }
        for _ in 0..200 {
            let r = random::<8>();
            let p: Vec<u8> = (0..(r[0] as usize % 150))
                .map(|_| random::<1>()[0])
                .collect();
            let s: Vec<u8> = (0..(r[1] as usize % 150))
                .map(|_| random::<1>()[0])
                .collect();
            cases.push((p, s, 1 + u32::from(r[2]) * 4, 1 + r[3] as usize));
        }
        for (i, (pw, salt, it, out_len)) in cases.iter().enumerate() {
            let mut a = vec![0u8; *out_len];
            pbkdf2::derive(
                aws_alg,
                NonZeroU32::new(*it).expect("iterations"),
                salt,
                pw,
                &mut a,
            );
            let mut b = vec![0u8; *out_len];
            if bits == 384 {
                ::pbkdf2::pbkdf2_hmac::<sha2::Sha384>(pw, salt, *it, &mut b);
            } else {
                ::pbkdf2::pbkdf2_hmac::<sha2::Sha512>(pw, salt, *it, &mut b);
            }
            tally.check(
                format!(
                    "#{i} pw={} salt={} c={} dkLen={}",
                    pw.len(),
                    salt.len(),
                    it,
                    out_len
                ),
                a == b,
                || "outputs differ".into(),
            );
        }
        tally.finish();
    }
}
