//! The TypeScript package's own vector files, unchanged: the hybrid-v1 vectors, NIST ACVP ML-KEM-768 and ML-DSA-65
//! cases, plus RFC known answers for the classical parts and a check of suite 2 against RustCrypto's `x-wing`.
#![allow(deprecated)]
mod common;

use common::{h, read};
use ml_kem::array::Array;
use ml_kem::ml_kem_768::{Ciphertext, DecapsulationKey, EncapsulationKey};
use ml_kem::{Decapsulate, ExpandedKeyEncoding, KeyExport};
use pq_channel::*;

#[test]
fn hybrid_v1_vectors() {
    let v = read("hybrid-v1.json");
    assert_eq!(v["suite"], suite::SUITE);
    let cases = v["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 3);
    for c in cases {
        let kp = generate_key_pair(Some(&h(&c["seed"]))).unwrap();
        assert_eq!(to_hex(&kp.public_key), c["publicKey"].as_str().unwrap());
        let r: [u8; 64] = h(&c["randomness"]).try_into().unwrap();
        let e = kem::encapsulate_derand(&kp.public_key, &r).unwrap();
        assert_eq!(to_hex(&e.enc), c["enc"].as_str().unwrap());
        assert_eq!(to_hex(e.shared_secret.as_ref()), c["sharedSecret"].as_str().unwrap());
        assert_eq!(
            to_hex(decapsulate(kp.secret_key.as_ref(), &h(&c["enc"])).unwrap().as_ref()),
            c["sharedSecret"].as_str().unwrap()
        );
        let context = c["context"].as_str().unwrap();
        let o = SealOptions {
            context: context.as_bytes(),
            pad_block: c["padBlock"].as_u64().unwrap_or(0) as usize,
            ..SealOptions::default()
        };
        let b = hazmat::seal_derand(&kp.public_key, &h(&c["message"]), &o, suite::kind::SEAL, &r).unwrap();
        assert_eq!(to_hex(&b), c["sealedBox"].as_str().unwrap());
        assert_eq!(open(kp.secret_key.as_ref(), &h(&c["sealedBox"]), &o).unwrap(), h(&c["message"]));
    }
}

#[test]
fn nist_acvp_ml_kem_768() {
    let v = read("ml-kem-768.json");
    for c in v["keyGen"].as_array().unwrap() {
        let seed = Array::try_from([h(&c["d"]), h(&c["z"])].concat().as_slice()).unwrap();
        let dk = DecapsulationKey::from_seed(seed);
        assert_eq!(
            to_hex(dk.encapsulation_key().to_bytes().as_slice()),
            c["ek"].as_str().unwrap().to_lowercase()
        );
        assert_eq!(to_hex(dk.to_expanded_bytes().as_slice()), c["dk"].as_str().unwrap().to_lowercase());
    }
    for c in v["encapsulation"].as_array().unwrap() {
        let ek = EncapsulationKey::new(&Array::try_from(h(&c["ek"]).as_slice()).unwrap()).unwrap();
        let (ct, k) = ek.encapsulate_deterministic(&Array::try_from(h(&c["m"]).as_slice()).unwrap());
        assert_eq!(to_hex(ct.as_slice()), c["c"].as_str().unwrap().to_lowercase());
        assert_eq!(to_hex(k.as_slice()), c["k"].as_str().unwrap().to_lowercase());
    }
    for c in v["decapsulation"].as_array().unwrap() {
        let dk = DecapsulationKey::from_expanded_bytes(&Array::try_from(h(&c["dk"]).as_slice()).unwrap()).unwrap();
        let k = dk.decapsulate(&Ciphertext::try_from(h(&c["c"]).as_slice()).unwrap());
        // ACVP decapsulation cases include implicit-rejection ones: the expected k is the rejection secret.
        assert_eq!(to_hex(k.as_slice()), c["k"].as_str().unwrap().to_lowercase(), "tcId {}", c["tcId"]);
    }
}

#[test]
fn nist_acvp_ml_dsa_65_sigver() {
    use ml_dsa::{MlDsa65, Signature, VerifyingKey};
    let v = read("ml-dsa-65.json");
    let cases = v["sigVer"].as_array().unwrap();
    assert!(!cases.is_empty());
    for c in cases {
        let pk: [u8; 1952] = h(&c["pk"]).try_into().unwrap();
        let vk = VerifyingKey::<MlDsa65>::decode(&pk.into());
        let ok = Signature::<MlDsa65>::try_from(h(&c["signature"]).as_slice())
            .is_ok_and(|s| vk.verify_with_context(&h(&c["message"]), &h(&c["context"]), &s));
        assert_eq!(ok, c["testPassed"].as_bool().unwrap(), "tcId {}", c["tcId"]);
    }
}

#[test]
fn x25519_rfc7748_and_low_order_points() {
    let a = from_hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a").unwrap();
    let b = from_hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb").unwrap();
    let pa = x25519_dalek::x25519(a.clone().try_into().unwrap(), x25519_dalek::X25519_BASEPOINT_BYTES);
    let pb = x25519_dalek::x25519(b.try_into().unwrap(), x25519_dalek::X25519_BASEPOINT_BYTES);
    assert_eq!(to_hex(&pa), "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
    assert_eq!(to_hex(&pb), "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    assert_eq!(
        to_hex(&x25519_dalek::x25519(a.try_into().unwrap(), pb)),
        "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
    );
    // A public key whose X25519 part is a low-order point is refused by both suites.
    for st in [SuiteId::V1Hybrid, SuiteId::XWing] {
        let kp = st.generate_key_pair(Some(&[1u8; 32])).unwrap();
        let mut bad = kp.public_key.clone();
        let x = if st == SuiteId::V1Hybrid { 0..32 } else { 1184..1216 };
        bad[x].fill(0);
        assert!(st.encapsulate(&bad).is_err(), "{st:?}");
    }
}

#[test]
fn suite_2_matches_rustcrypto_x_wing() {
    use x_wing::{Decapsulate as _, KeyExport as _};
    for i in 0..8u8 {
        let seed = [i.wrapping_mul(29).wrapping_add(3); 32];
        let ours = suites::SuiteId::XWing.generate_key_pair(Some(&seed)).unwrap();
        let dk = x_wing::DecapsulationKey::from(seed);
        let ek = x_wing::Decapsulator::encapsulation_key(&dk).clone();
        assert_eq!(ek.to_bytes().as_slice(), ours.public_key.as_slice());
        let r: [u8; 64] = core::array::from_fn(|j| (j as u8).wrapping_mul(i + 1));
        let (ct, ss) = ek.encapsulate_deterministic(&r.into());
        let mine = xwing::encapsulate_derand(&ours.public_key, &r).unwrap();
        assert_eq!(ct.as_slice(), mine.enc.as_slice());
        assert_eq!(ss.as_slice(), mine.shared_secret.as_ref());
        assert_eq!(
            dk.decapsulate(&ct).as_slice(),
            xwing::decapsulate(&seed, &mine.enc).unwrap().as_ref()
        );
    }
}
