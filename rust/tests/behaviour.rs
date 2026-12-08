//! Behaviour tests, ported from the TypeScript package's tests: tamper evidence, wrong keys and contexts, suite
//! opt-in, card and note validation, pairing attacks and session replay.
use pq_channel::card::{luhn_valid, CardDetails, CardOptions};
use pq_channel::notes::{NoteSender, PaymentNote};
use pq_channel::pairing::{accept_answer, answer_offer, code_for, create_offer, decode_offer, normalize_code, AnswerOptions, OfferOptions};
use pq_channel::suites::{decode_suite_list, encode_suite_list, negotiation_transcript};
use pq_channel::*;

fn kp(b: u8) -> KeyPair {
    generate_key_pair(Some(&[b; 32])).unwrap()
}

#[test]
fn key_sizes_determinism_and_freshness() {
    let a = kp(1);
    assert_eq!(a.public_key.len(), 1216);
    assert_eq!(kp(1).public_key, a.public_key);
    assert_ne!(kp(2).public_key, a.public_key);
    assert_eq!(public_key_of(a.secret_key.as_ref()).unwrap(), a.public_key);
    let e1 = encapsulate(&a.public_key).unwrap();
    let e2 = encapsulate(&a.public_key).unwrap();
    assert_ne!(e1.enc, e2.enc);
    assert_eq!(e1.enc.len(), 1120);
    assert_eq!(decapsulate(a.secret_key.as_ref(), &e1.enc).unwrap(), e1.shared_secret);
    assert_ne!(decapsulate(kp(2).secret_key.as_ref(), &e1.enc).unwrap(), e1.shared_secret);
    // either half of enc changes the secret (ML-KEM implicit rejection; X25519 a different point)
    for i in [0usize, 40, 1119] {
        let mut bad = e1.enc.clone();
        bad[i] ^= 1;
        if let Ok(ss) = decapsulate(a.secret_key.as_ref(), &bad) {
            assert_ne!(ss, e1.shared_secret);
        }
    }
    assert!(decapsulate(a.secret_key.as_ref(), &e1.enc[1..]).is_err());
    assert!(encapsulate(&a.public_key[1..]).is_err());
    assert!(generate_key_pair(Some(&[0u8; 31])).is_err());
    assert_eq!(fingerprint(&a.public_key).unwrap().len(), 16);
    assert_ne!(fingerprint(&a.public_key).unwrap(), fingerprint(&kp(2).public_key).unwrap());
}

#[test]
fn seal_round_trip_tamper_and_wrong_inputs() {
    let a = kp(3);
    let msg = b"hello, sealed box";
    let aad = b"outside".as_slice();
    let o = SealOptions {
        context: b"ctx",
        aad,
        pad_block: 32,
        ..SealOptions::default()
    };
    let b = seal(&a.public_key, msg, &o).unwrap();
    assert_eq!(b.len(), SEAL_OVERHEAD + 32);
    assert_eq!(open(a.secret_key.as_ref(), &b, &o).unwrap(), msg);
    assert_eq!(kind_of(&b).unwrap(), 1);
    assert_eq!(suite_of(&b).unwrap(), SuiteId::V1Hybrid);
    for i in [0usize, 1, 2, 40, 1121, 1122, b.len() - 1] {
        let mut t = b.clone();
        t[i] ^= 1;
        assert!(open(a.secret_key.as_ref(), &t, &o).is_err(), "byte {i}");
    }
    assert!(open(kp(4).secret_key.as_ref(), &b, &o).is_err());
    assert!(open(
        a.secret_key.as_ref(),
        &b,
        &SealOptions {
            context: b"other",
            ..o.clone()
        }
    )
    .is_err());
    assert!(open(a.secret_key.as_ref(), &b, &SealOptions { aad: b"x", ..o.clone() }).is_err());
    assert!(open(a.secret_key.as_ref(), &b[..b.len() - 1], &o).is_err());
    assert!(open(a.secret_key.as_ref(), &[], &o).is_err());
    let e = seal(&a.public_key, b"", &SealOptions::default()).unwrap();
    assert_eq!(open(a.secret_key.as_ref(), &e, &SealOptions::default()).unwrap(), b"");
    let big = vec![7u8; 100_000];
    let bb = seal(&a.public_key, &big, &SealOptions::default()).unwrap();
    assert_eq!(open(a.secret_key.as_ref(), &bb, &SealOptions::default()).unwrap(), big);
    // padding hides the length inside a block
    let p = SealOptions {
        pad_block: 64,
        ..SealOptions::default()
    };
    assert_eq!(
        seal(&a.public_key, b"a", &p).unwrap().len(),
        seal(&a.public_key, &[1u8; 60], &p).unwrap().len()
    );
}

#[test]
fn suite_2_is_opt_in_and_authenticated() {
    let k = SuiteId::XWing.generate_key_pair(Some(&[2u8; 32])).unwrap();
    let both = [SuiteId::V1Hybrid, SuiteId::XWing];
    let o = SealOptions {
        context: b"c",
        suite: SuiteId::XWing,
        accept: &both,
        ..SealOptions::default()
    };
    let b = seal(&k.public_key, b"m", &o).unwrap();
    assert_eq!(suite_of(&b).unwrap(), SuiteId::XWing);
    assert_eq!(open(k.secret_key.as_ref(), &b, &o).unwrap(), b"m");
    let default_accept = SealOptions {
        context: b"c",
        ..SealOptions::default()
    };
    assert!(open(k.secret_key.as_ref(), &b, &default_accept)
        .unwrap_err()
        .message()
        .contains("not accepted"));
    let mut relabelled = b.clone();
    relabelled[0] = 1;
    assert!(open(k.secret_key.as_ref(), &relabelled, &o).is_err());
    // one seed, two suites, two different public keys
    assert_ne!(kp(2).public_key, k.public_key);
    assert!(
        seal(&kp(2).public_key, b"m", &o).is_err(),
        "a suite-1 key is not a valid X-Wing key"
    );
}

#[test]
fn negotiation_and_suite_lists() {
    assert_eq!(negotiate(&[2, 1], &[1, 2]).unwrap(), SuiteId::XWing);
    assert_eq!(negotiate(&[1, 2], &[2, 1]).unwrap(), SuiteId::V1Hybrid);
    assert_eq!(negotiate(&[2, 1], &[1, 9]).unwrap(), SuiteId::V1Hybrid);
    assert!(negotiate(&[2], &[1]).is_err());
    assert!(negotiate(&[7], &[7]).unwrap_err().message().contains("unknown cipher suite"));
    assert_eq!(decode_suite_list(&encode_suite_list(&[2, 1]).unwrap()).unwrap(), vec![2, 1]);
    assert!(encode_suite_list(&[]).is_err());
    assert!(encode_suite_list(&[1, 1]).is_err());
    assert!(decode_suite_list(&[2, 1]).is_err());
    assert!(decode_suite_list(&[2, 1, 1]).is_err());
    assert_ne!(
        negotiation_transcript(&[1], &[2, 1], 1).unwrap(),
        negotiation_transcript(&[2, 1], &[2, 1], 1).unwrap()
    );
}

#[test]
fn signatures_and_signed_boxes() {
    let s = generate_signing_key_pair(Some(&[5u8; 32])).unwrap();
    assert_eq!(s.public_key.len(), sign::SIGN_PUBLIC_KEY_LENGTH);
    assert_eq!(s.expanded_secret_key().len(), sign::SIGN_EXPANDED_SECRET_KEY_LENGTH);
    let sig = sign(&s.seed, b"m").unwrap();
    assert_eq!(sig.len(), sign::SIGNATURE_LENGTH);
    assert!(verify(&s.public_key, b"m", &sig));
    assert!(!verify(&s.public_key, b"n", &sig));
    assert!(!verify(&s.public_key[1..], b"m", &sig));
    let a = kp(6);
    let o = SealOptions::with_context("ctx");
    let b = seal_signed(&a.public_key, b"from s", &s.seed, &o).unwrap();
    assert_eq!(
        open_signed(a.secret_key.as_ref(), &a.public_key, &b, &s.public_key, &o).unwrap(),
        b"from s"
    );
    let other = generate_signing_key_pair(None).unwrap();
    assert!(open_signed(a.secret_key.as_ref(), &a.public_key, &b, &other.public_key, &o).is_err());
    // a plain box can't pass as a signed one, nor the other way round
    let plain = seal(&a.public_key, b"x", &o).unwrap();
    assert!(open_signed(a.secret_key.as_ref(), &a.public_key, &plain, &s.public_key, &o).is_err());
    assert!(open(a.secret_key.as_ref(), &b, &o).is_err());
}

fn card() -> CardDetails {
    CardDetails {
        pan: "4111111111111111".into(),
        cvv: "123".into(),
        exp_month: 12,
        exp_year: 2030,
        name: Some("A B".into()),
    }
}

#[test]
fn card_boxes() {
    assert!(luhn_valid("4111111111111111"));
    assert!(!luhn_valid("4111111111111112"));
    assert!(!luhn_valid("41111111111"));
    let d = kp(7);
    let o = CardOptions {
        card_id: "c1",
        not_after: None,
        now: Some(1_000),
    };
    let b = seal_card_details(&d.public_key, &card(), &o).unwrap();
    assert!(open_card_details(d.secret_key.as_ref(), &b, &o).unwrap() == card());
    let long = CardDetails {
        cvv: "1234".into(),
        name: Some("x".repeat(20)),
        ..card()
    };
    assert_eq!(
        seal_card_details(&d.public_key, &long, &o).unwrap().len(),
        b.len(),
        "CVV and name length don't show"
    );
    assert!(open_card_details(kp(8).secret_key.as_ref(), &b, &o).is_err());
    assert!(open_card_details(
        d.secret_key.as_ref(),
        &b,
        &CardOptions {
            card_id: "c2",
            ..o.clone()
        }
    )
    .is_err());
    assert!(open_card_details(
        d.secret_key.as_ref(),
        &b,
        &CardOptions {
            now: Some(1_601),
            ..o.clone()
        }
    )
    .unwrap_err()
    .message()
    .contains("expired"));
    for bad in [
        CardDetails {
            pan: "4111111111111112".into(),
            ..card()
        },
        CardDetails {
            cvv: "12".into(),
            ..card()
        },
        CardDetails { exp_month: 13, ..card() },
        CardDetails { exp_year: 1999, ..card() },
        CardDetails {
            name: Some("x".repeat(65)),
            ..card()
        },
    ] {
        assert!(seal_card_details(&d.public_key, &bad, &o).is_err());
    }
    assert!(seal_card_details(&d.public_key, &card(), &CardOptions { card_id: "", ..o.clone() }).is_err());
    assert!(seal_card_details(
        &d.public_key,
        &card(),
        &CardOptions {
            card_id: &"é".repeat(129),
            ..o
        }
    )
    .is_err());
}

#[test]
fn notes() {
    let r = kp(9);
    let n = PaymentNote {
        memo: Some("hi".into()),
        invoice: Some("https://x.example/1".into()),
        amount: Some("1.5".into()),
        asset: Some("USDC".into()),
    };
    let b = seal_note(&r.public_key, &n, "solana:1", None).unwrap();
    assert_eq!(open_note(r.secret_key.as_ref(), &b, "solana:1", None).unwrap(), n);
    assert!(open_note(r.secret_key.as_ref(), &b, "solana:2", None).is_err());
    let s = generate_signing_key_pair(None).unwrap();
    let sb = seal_note(&r.public_key, &n, "solana:1", Some(&s.seed)).unwrap();
    let from = NoteSender {
        sender_public_key: &s.public_key,
        recipient_public_key: &r.public_key,
    };
    assert_eq!(open_note(r.secret_key.as_ref(), &sb, "solana:1", Some(from)).unwrap(), n);
    assert!(
        open_note(r.secret_key.as_ref(), &b, "solana:1", Some(from)).is_err(),
        "unsigned note in signed mode"
    );
    for bad in [
        PaymentNote {
            invoice: Some("http://x".into()),
            ..PaymentNote::default()
        },
        PaymentNote {
            invoice: Some("https://a b".into()),
            ..PaymentNote::default()
        },
        PaymentNote {
            invoice: Some("https://".into()),
            ..PaymentNote::default()
        },
        PaymentNote {
            amount: Some("1.".into()),
            ..PaymentNote::default()
        },
        PaymentNote {
            amount: Some("-1".into()),
            ..PaymentNote::default()
        },
        PaymentNote {
            asset: Some("TOO_LONG_TICKER_X".into()),
            ..PaymentNote::default()
        },
        PaymentNote {
            memo: Some("x".repeat(2050)),
            ..PaymentNote::default()
        },
    ] {
        assert!(seal_note(&r.public_key, &bad, "b", None).is_err(), "{bad:?}");
    }
    assert!(seal_note(&r.public_key, &n, "", None).is_err());
}

#[test]
fn armor_round_trip() {
    let a = kp(10);
    let t = armor(ArmorLabel::PublicKey, &a.public_key);
    assert!(t.starts_with("everleaf-pk:"));
    assert_eq!(dearmor(ArmorLabel::PublicKey, &format!("\u{FEFF}  {t}\n")).unwrap(), a.public_key);
    assert!(dearmor(ArmorLabel::Box, &t).is_err());
}

#[test]
fn pairing_and_sessions() {
    let pending = create_offer(
        "Desktop",
        &OfferOptions {
            now: Some(1_000),
            ..OfferOptions::default()
        },
    )
    .unwrap();
    let phone = kp(11);
    let ao = AnswerOptions {
        label: "Phone",
        now: Some(1_010),
        expect_code: Some(&pending.code),
        randomness: None,
    };
    let (answer, mut resp) = answer_offer(&pending.bytes, &phone, &ao).unwrap();
    let mut init = accept_answer(&pending, &answer, Some(1_020)).unwrap();
    assert_eq!(init.sas, resp.sas);
    assert_eq!(init.sas.len(), 6);
    assert_eq!(init.peer_public_key, phone.public_key);
    assert_eq!(init.peer_label, "Phone");
    let f = init.session.encrypt(b"to phone").unwrap();
    assert_eq!(resp.session.decrypt(&f).unwrap(), b"to phone");
    assert!(resp.session.decrypt(&f).is_err(), "replay");
    assert!(init.session.decrypt(&f).is_err(), "reflection");
    let f1 = resp.session.encrypt(b"1").unwrap();
    let f2 = resp.session.encrypt(b"2").unwrap();
    assert_eq!(init.session.decrypt(&f2).unwrap(), b"2");
    assert!(init.session.decrypt(&f1).is_err(), "reordering");
    let mut t = resp.session.encrypt(b"3").unwrap();
    let last = t.len() - 1;
    t[last] ^= 1;
    assert!(init.session.decrypt(&t).is_err(), "tampering");

    // typed code normalisation
    let typed = pending.code.to_lowercase().replace('-', " ");
    assert_eq!(normalize_code(&typed).unwrap(), pending.code);
    assert_eq!(normalize_code("o1il-0000").unwrap(), "0111-0000");
    assert!(normalize_code("abc").is_none());
    assert!(normalize_code("UUUU-UUUU").is_none(), "U is not in the Crockford alphabet");
    assert!(answer_offer(
        &pending.bytes,
        &phone,
        &AnswerOptions {
            expect_code: Some("0000-0000"),
            ..ao.clone()
        }
    )
    .is_err());

    // a relay that swaps the answer: a different responder gives a different SAS
    let (answer2, resp2) = answer_offer(&pending.bytes, &kp(12), &ao).unwrap();
    assert_ne!(resp2.sas, resp.sas);
    let init2 = accept_answer(&pending, &answer2, Some(1_020)).unwrap();
    assert_ne!(init2.sas, resp.sas);

    // changed answer, another offer's answer, expired offer
    let mut bad = answer.clone();
    bad[2 + 16 + 5] ^= 1;
    assert!(accept_answer(&pending, &bad, Some(1_020)).is_err());
    let other = create_offer(
        "Other",
        &OfferOptions {
            now: Some(1_000),
            ..OfferOptions::default()
        },
    )
    .unwrap();
    assert!(accept_answer(&other, &answer, Some(1_020)).is_err());
    assert!(accept_answer(&pending, &answer, Some(1_301)).is_err());
    assert!(answer_offer(
        &pending.bytes,
        &phone,
        &AnswerOptions {
            now: Some(1_301),
            ..ao.clone()
        }
    )
    .is_err());
    assert!(
        answer_offer(
            &pending.bytes,
            &phone,
            &AnswerOptions {
                now: Some(900),
                ..ao.clone()
            }
        )
        .is_err(),
        "from the future"
    );

    // offer encoding
    let d = decode_offer(&pending.bytes).unwrap();
    assert_eq!(d, pending.offer);
    assert_eq!(code_for(&d.session_id), pending.code);
    assert!(create_offer(&"x".repeat(33), &OfferOptions::default()).is_err());
    assert!(decode_offer(&pending.bytes[..pending.bytes.len() - 1]).is_err());
}

#[test]
fn a_leading_byte_order_mark_in_a_label_survives_pairing() {
    let pending = create_offer(
        "\u{FEFF}Desk",
        &OfferOptions {
            now: Some(1_000),
            ..OfferOptions::default()
        },
    )
    .unwrap();
    assert_eq!(decode_offer(&pending.bytes).unwrap().label, "\u{FEFF}Desk");
    let ao = AnswerOptions {
        label: "\u{FEFF}Phone",
        now: Some(1_000),
        expect_code: None,
        randomness: None,
    };
    let (answer, resp) = answer_offer(&pending.bytes, &kp(13), &ao).unwrap();
    let init = accept_answer(&pending, &answer, Some(1_000)).unwrap();
    assert_eq!(init.sas, resp.sas);
    assert_eq!(init.peer_label, "\u{FEFF}Phone");
}
