//! Diagnostic: SLH-DSA-SHAKE-256s round trip and ACVP vector checks on this build.
#![forbid(unsafe_code)]
use oqs::sig;
use pqmax_kat::{hex, json};

fn main() {
    oqs::init();
    let sg = sig::Sig::new(sig::Algorithm::SlhDsaPureShake256s).unwrap();
    let (pk, sk) = sg.keypair().unwrap();
    let m = b"round trip";
    let s1 = sg.sign(m, &sk).unwrap();
    println!(
        "fresh keypair: sign+verify (no ctx) ok = {}",
        sg.verify(m, &s1, &pk).is_ok()
    );
    println!(
        "fresh keypair: sk[64..128] == pk (FIPS 205 layout): {}",
        sk.as_ref()[64..128] == pk.as_ref()[..]
    );
    let s2 = sg.sign_with_ctx_str(m, b"ctx", &sk).unwrap();
    println!(
        "fresh keypair: sign+verify (ctx) ok = {}",
        sg.verify_with_ctx_str(m, &s2, b"ctx", &pk).is_ok()
    );

    let d = json("acvp/SLH-DSA-sigGen-FIPS205/internalProjection.json");
    for g in d["testGroups"].as_array().unwrap() {
        if g["parameterSet"] != "SLH-DSA-SHAKE-256s"
            || g["signatureInterface"] != "external"
            || g["preHash"] != "pure"
        {
            continue;
        }
        let t = &g["tests"][0];
        let (vpk, vsk) = (
            hex(t["pk"].as_str().unwrap()),
            hex(t["sk"].as_str().unwrap()),
        );
        let msg = hex(t["message"].as_str().unwrap());
        let ctx = hex(t["context"].as_str().unwrap_or(""));
        let pkr = sg.public_key_from_bytes(&vpk).unwrap();
        let skr = sg.secret_key_from_bytes(&vsk).unwrap();
        let ours = sg.sign_with_ctx_str(&msg, &ctx, skr).unwrap();
        println!(
            "tc {} det={} vector sk: our sign + verify ok = {}",
            t["tcId"],
            g["deterministic"],
            sg.verify_with_ctx_str(&msg, &ours, &ctx, pkr).is_ok()
        );
        println!(
            "   sk[32..64] == pk[0..32] (PK.seed): {}",
            vsk[64..96] == vpk[0..32]
        );
        let vs = hex(t["signature"].as_str().unwrap());
        println!(
            "   vector signature verifies = {}",
            sg.verify_with_ctx_str(&msg, sg.signature_from_bytes(&vs).unwrap(), &ctx, pkr)
                .is_ok()
        );
        println!(
            "   our R == vector R (first 32 bytes): {}",
            ours.as_ref()[..32] == vs[..32]
        );
    }
}
