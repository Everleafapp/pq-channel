//! Property tests (proptest): round trips over random inputs, and parsers that never panic.
use pq_channel::pairing::{decode_offer, normalize_code};
use pq_channel::suites::{decode_suite_list, encode_suite_list};
use pq_channel::*;
use proptest::prelude::*;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn seal_open_round_trip(seed in any::<[u8; 32]>(), msg in proptest::collection::vec(any::<u8>(), 0..512),
                            ctx in proptest::collection::vec(any::<u8>(), 0..64), aad in proptest::collection::vec(any::<u8>(), 0..64),
                            pad_block in prop_oneof![Just(0usize), 1usize..300], xwing in any::<bool>()) {
        let st = if xwing { SuiteId::XWing } else { SuiteId::V1Hybrid };
        let kp = st.generate_key_pair(Some(&seed)).unwrap();
        let accept = [st];
        let o = SealOptions { context: &ctx, aad: &aad, pad_block, suite: st, accept: &accept };
        let b = seal(&kp.public_key, &msg, &o).unwrap();
        prop_assert_eq!(suite_of(&b).unwrap(), st);
        prop_assert_eq!(open(kp.secret_key.as_ref(), &b, &o).unwrap(), msg);
        if pad_block > 0 {
            prop_assert_eq!((b.len() - SEAL_OVERHEAD) % pad_block, 0);
        }
    }

    #[test]
    fn any_single_bit_flip_is_refused(seed in any::<[u8; 32]>(), msg in proptest::collection::vec(any::<u8>(), 0..64), bit in any::<usize>()) {
        let kp = generate_key_pair(Some(&seed)).unwrap();
        let o = SealOptions::with_context("flip");
        let mut b = seal(&kp.public_key, &msg, &o).unwrap();
        let i = bit % (b.len() * 8);
        b[i / 8] ^= 1 << (i % 8);
        prop_assert!(open(kp.secret_key.as_ref(), &b, &o).is_err());
    }

    #[test]
    fn base64url_and_hex_round_trip(b in proptest::collection::vec(any::<u8>(), 0..200)) {
        prop_assert_eq!(from_base64url(&to_base64url(&b)).unwrap(), b.clone());
        prop_assert_eq!(from_hex(&to_hex(&b)).unwrap(), b);
    }

    #[test]
    fn pad_round_trip(b in proptest::collection::vec(any::<u8>(), 0..300), block in 1usize..100) {
        let p = pad::pad(&b, block).unwrap();
        prop_assert_eq!(p.len() % block, 0);
        prop_assert!(p.len() > b.len());
        prop_assert_eq!(pad::unpad(&p).unwrap(), &b[..]);
    }

    #[test]
    fn suite_lists_round_trip(ids in proptest::collection::btree_set(1u8..=255, 1..32)) {
        let ids: Vec<u8> = ids.into_iter().collect();
        prop_assert_eq!(decode_suite_list(&encode_suite_list(&ids).unwrap()).unwrap(), ids);
    }

    #[test]
    fn parsers_never_panic(b in proptest::collection::vec(any::<u8>(), 0..3000), s in ".{0,40}") {
        let _ = decode_offer(&b);
        let _ = decode_suite_list(&b);
        let _ = kind_of(&b);
        let _ = open(&[1u8; 32], &b, &SealOptions::default());
        let _ = normalize_code(&s);
        let _ = from_base64url(&s);
        let _ = dearmor(ArmorLabel::Note, &s);
    }

    #[test]
    fn session_frames_in_order(msgs in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..100), 1..10)) {
        let mut a = Session::new(&[1u8; 32], &[2u8; 32], b"id").unwrap();
        let mut b = Session::new(&[2u8; 32], &[1u8; 32], b"id").unwrap();
        for m in &msgs {
            let f = a.encrypt(m).unwrap();
            prop_assert_eq!(&b.decrypt(&f).unwrap(), m);
            prop_assert!(b.decrypt(&f).is_err());
        }
    }
}
