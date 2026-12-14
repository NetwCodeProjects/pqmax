//! Reachability probe: proves which aws-lc-rs APIs the shipped feature set
//! (`default-features = false, features = ["fips", "alloc"]`) exposes, and
//! that the linked AWS-LC is running in FIPS mode.
//!
//! Run: cargo test --release -p pqmax-kat --test api_probe -- --nocapture
#![forbid(unsafe_code)]

use aws_lc_rs::kem::{DecapsulationKey, ML_KEM_1024};
use aws_lc_rs::signature::{
    KeyPair, ML_DSA_87, ML_DSA_87_SIGNING, PqdsaKeyPair, UnparsedPublicKey,
};

#[test]
fn fips_mode_and_versions() {
    aws_lc_rs::try_fips_mode().expect("AWS-LC is not in FIPS mode");
    println!("probe: FIPS_mode() = 1");
    println!("probe: awslc_version() = {}", aws_lc_rs::awslc_version());
    println!("probe: fips_version() = {:?}", aws_lc_rs::fips_version());
}

/// Path: aws_lc_rs::kem::ML_KEM_1024 (stable; no extra feature).
#[test]
fn ml_kem_1024_reachable() {
    let dk = DecapsulationKey::generate(&ML_KEM_1024).expect("keygen");
    let ek = dk.encapsulation_key().expect("ek");
    assert_eq!(ek.key_bytes().expect("ek bytes").as_ref().len(), 1568);
    let (ct, ss_enc) = ek.encapsulate().expect("encaps");
    assert_eq!(ct.as_ref().len(), 1568);
    let ss_dec = dk.decapsulate(ct.as_ref().into()).expect("decaps");
    assert_eq!(ss_enc.as_ref(), ss_dec.as_ref());
    assert_eq!(ss_dec.as_ref().len(), 32);
    println!("probe: aws_lc_rs::kem::ML_KEM_1024 reachable (ek 1568, ct 1568, ss 32)");
}

/// Path: aws_lc_rs::signature::{ML_DSA_87_SIGNING, ML_DSA_87, PqdsaKeyPair}
/// (stable in 1.20.0; the `unstable` feature is NOT enabled).
#[test]
fn ml_dsa_87_reachable() {
    let kp = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).expect("keygen");
    let pk = kp.public_key().as_ref().to_vec();
    assert_eq!(pk.len(), 2592);
    let msg = b"pqmax api probe";
    let mut sig = vec![0u8; 4627];
    let n = kp.sign(msg, &mut sig).expect("sign");
    assert_eq!(n, 4627);
    UnparsedPublicKey::new(&ML_DSA_87, &pk)
        .verify(msg, &sig[..n])
        .expect("verify");
    sig[0] ^= 1;
    assert!(
        UnparsedPublicKey::new(&ML_DSA_87, &pk)
            .verify(msg, &sig[..n])
            .is_err()
    );
    println!("probe: aws_lc_rs::signature::ML_DSA_87_SIGNING reachable (pk 2592, sig 4627)");
}
