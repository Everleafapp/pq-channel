//! Writes tests/vectors/cross-rust.json: the same layout as the TypeScript package's cross-ts.json, made by this
//! crate with different fixed inputs. The TypeScript tests check it byte for byte.
//!
//! Run from the crate folder: `cargo run --example gen_vectors`
use pq_channel::card::{CardDetails, CardOptions};
use pq_channel::hazmat::{seal_card_derand, seal_derand, seal_note_derand_with};
use pq_channel::notes::PaymentNote;
use pq_channel::pairing::{accept_answer, answer_offer, create_offer, AnswerOptions, OfferOptions};
use pq_channel::suites::negotiation_transcript;
use pq_channel::*;
use serde_json::{json, Value};

/// b[j] = (j * a + c) mod 256
fn pat<const N: usize>(a: usize, c: usize) -> [u8; N] {
    core::array::from_fn(|j| ((j * a + c) & 255) as u8)
}

fn main() {
    let mut kem = vec![];
    let mut seals = vec![];
    for st in [SuiteId::V1Hybrid, SuiteId::XWing] {
        for i in 0..2usize {
            let sb = st.byte() as usize;
            let seed: [u8; 32] = pat(101 + i, 5 * sb + i);
            let randomness: [u8; 64] = pat(103 + i, 9 * sb + i);
            let kp = st.generate_key_pair(Some(&seed)).unwrap();
            let e = st.encapsulate_derand(&kp.public_key, &randomness).unwrap();
            kem.push(json!({"suite": sb, "seed": to_hex(&seed), "publicKey": to_hex(&kp.public_key), "randomness": to_hex(&randomness), "enc": to_hex(&e.enc), "sharedSecret": to_hex(e.shared_secret.as_ref())}));
            let message = format!("rust seal {sb}/{i} é ✓").into_bytes();
            let context: Vec<u8> = if i == 1 { format!("rust-ctx:{sb}").into_bytes() } else { vec![] };
            let aad: Vec<u8> = if i == 1 { pat::<7>(2, 3).to_vec() } else { vec![] };
            let pad_block = if i == 1 { 48 } else { 0 };
            let o = SealOptions {
                context: &context,
                aad: &aad,
                pad_block,
                suite: st,
                ..SealOptions::default()
            };
            let b = seal_derand(&kp.public_key, &message, &o, suite::kind::SEAL, &randomness).unwrap();
            seals.push(json!({"suite": sb, "seed": to_hex(&seed), "randomness": to_hex(&randomness), "kind": 1, "context": to_hex(&context), "aad": to_hex(&aad), "padBlock": pad_block, "message": to_hex(&message), "box": to_hex(&b)}));
        }
    }

    let mut signed = vec![];
    for st in [SuiteId::V1Hybrid, SuiteId::XWing] {
        let sb = st.byte() as usize;
        let recipient_seed: [u8; 32] = pat(107, sb);
        let kp = st.generate_key_pair(Some(&recipient_seed)).unwrap();
        let sign_seed: [u8; 32] = pat(109, 50 + sb);
        let signer = generate_signing_key_pair(Some(&sign_seed)).unwrap();
        let rnd: [u8; 32] = pat(113, sb);
        let randomness: [u8; 64] = pat(127, sb);
        let context = format!("rust-signed:{sb}").into_bytes();
        let message = b"signed by rust".to_vec();
        let payload = [
            b"signed-seal".as_slice(),
            &fingerprint(&kp.public_key).unwrap(),
            &(context.len() as u32).to_be_bytes(),
            &context,
            &message,
        ]
        .concat();
        let sig = sign::sign_with_rnd(&signer.seed, &payload, &rnd);
        let o = SealOptions {
            context: &context,
            suite: st,
            ..SealOptions::default()
        };
        let b = seal_derand(
            &kp.public_key,
            &[sig.as_slice(), &message].concat(),
            &o,
            suite::kind::SIGNED_SEAL,
            &randomness,
        )
        .unwrap();
        signed.push(json!({"suite": sb, "recipientSeed": to_hex(&recipient_seed), "signSeed": to_hex(&sign_seed), "signPublicKey": to_hex(&signer.public_key), "rnd": to_hex(&rnd), "randomness": to_hex(&randomness), "context": to_hex(&context), "message": to_hex(&message), "box": to_hex(&b)}));
    }

    let mut cards = vec![];
    let card_inputs = [
        CardDetails {
            pan: "378282246310005".into(),
            cvv: "1234".into(),
            exp_month: 1,
            exp_year: 2030,
            name: Some("Grace \\ Hopper \t 名".into()),
        },
        CardDetails {
            pan: "6011111111111117".into(),
            cvv: "000".into(),
            exp_month: 7,
            exp_year: 2099,
            name: None,
        },
    ];
    for (i, card) in card_inputs.iter().enumerate() {
        let seed: [u8; 32] = pat(131, i);
        let kp = generate_key_pair(Some(&seed)).unwrap();
        let randomness: [u8; 64] = pat(137, i);
        let card_id = format!("rust-card-{i}-ж");
        let not_after = 1_950_000_000 + i as u64;
        let o = CardOptions {
            card_id: &card_id,
            not_after: Some(not_after),
            now: Some(not_after - 10),
        };
        let b = seal_card_derand(&kp.public_key, card, &o, &randomness).unwrap();
        let mut c = json!({"pan": card.pan, "cvv": card.cvv, "expMonth": card.exp_month, "expYear": card.exp_year});
        if let Some(n) = &card.name {
            c["name"] = json!(n);
        }
        cards.push(json!({"seed": to_hex(&seed), "randomness": to_hex(&randomness), "cardId": card_id, "now": not_after - 10, "notAfter": not_after, "card": c, "box": to_hex(&b)}));
    }

    let mut notes = vec![];
    {
        let seed: [u8; 32] = pat(139, 1);
        let kp = generate_key_pair(Some(&seed)).unwrap();
        let note = PaymentNote {
            memo: Some("rust \"memo\" \u{7f} 🌿".into()),
            invoice: Some("https://example.org/pay?x=1".into()),
            amount: Some("0.001".into()),
            asset: Some("SOL".into()),
        };
        let randomness: [u8; 64] = pat(149, 1);
        let binding = "base:0xabc:25.00";
        let b = seal_note_derand_with(&kp.public_key, &note, binding, None, &randomness).unwrap();
        notes.push(json!({"seed": to_hex(&seed), "randomness": to_hex(&randomness), "binding": binding, "note": {"memo": note.memo, "invoice": note.invoice, "amount": note.amount, "asset": note.asset}, "box": to_hex(&b)}));

        let sign_seed: [u8; 32] = pat(151, 2);
        let signer = generate_signing_key_pair(Some(&sign_seed)).unwrap();
        let rnd: [u8; 32] = pat(157, 2);
        let randomness2: [u8; 64] = pat(163, 2);
        let note2 = PaymentNote {
            amount: Some("5".into()),
            asset: Some("USDT".into()),
            ..PaymentNote::default()
        };
        let b2 = seal_note_derand_with(&kp.public_key, &note2, binding, Some((&sign_seed, &rnd)), &randomness2).unwrap();
        notes.push(json!({"seed": to_hex(&seed), "randomness": to_hex(&randomness2), "binding": binding, "note": {"amount": "5", "asset": "USDT"}, "signSeed": to_hex(&sign_seed), "signPublicKey": to_hex(&signer.public_key), "rnd": to_hex(&rnd), "box": to_hex(&b2)}));
    }

    let mut pairing = vec![];
    {
        let offer_seed: [u8; 32] = pat(167, 1);
        let session_id: [u8; 16] = pat(173, 1);
        let created_at = 1_850_000_000u64;
        let pending = create_offer(
            "Mac",
            &OfferOptions {
                now: Some(created_at),
                seed: Some(&offer_seed),
                session_id: Some(session_id),
            },
        )
        .unwrap();
        let device_seed: [u8; 32] = pat(179, 1);
        let device = generate_key_pair(Some(&device_seed)).unwrap();
        let randomness: [u8; 64] = pat(181, 1);
        let now = created_at + 299;
        let (answer, mut resp) = answer_offer(
            &pending.bytes,
            &device,
            &AnswerOptions {
                label: "Phone ✓ ф",
                now: Some(now),
                expect_code: None,
                randomness: Some(&randomness),
            },
        )
        .unwrap();
        let mut init = accept_answer(&pending, &answer, Some(now)).unwrap();
        assert_eq!(init.sas, resp.sas);
        let mut frames = vec![];
        for (k, dir) in ["r2i", "i2r", "i2r", "r2i"].iter().enumerate() {
            let pt = format!("{dir} rust frame {k}").into_bytes();
            let f = if *dir == "i2r" {
                init.session.encrypt(&pt).unwrap()
            } else {
                resp.session.encrypt(&pt).unwrap()
            };
            frames.push(json!({"dir": dir, "plaintext": to_hex(&pt), "frame": to_hex(&f)}));
        }
        pairing.push(json!({"offerSeed": to_hex(&offer_seed), "sessionId": to_hex(&session_id), "createdAt": created_at, "offerLabel": "Mac", "offer": to_hex(&pending.bytes), "code": pending.code, "deviceSeed": to_hex(&device_seed), "answerLabel": "Phone ✓ ф", "randomness": to_hex(&randomness), "now": now, "answer": to_hex(&answer), "sas": resp.sas, "frames": frames}));
    }

    let mut armors = vec![];
    for (label, n) in [
        (ArmorLabel::Card, 0usize),
        (ArmorLabel::Answer, 1),
        (ArmorLabel::Box, 2),
        (ArmorLabel::PublicKey, 5),
    ] {
        let b: Vec<u8> = (0..n * 5 + 2).map(|j| ((j * 7 + n) & 255) as u8).collect();
        armors.push(json!({"label": label.as_str(), "bytes": to_hex(&b), "text": armor(label, &b)}));
    }

    let fingerprints: Vec<Value> = kem
        .iter()
        .filter(|k| k["suite"] == 1)
        .map(|k| json!({"publicKey": k["publicKey"], "fingerprint": to_hex(&fingerprint(&from_hex(k["publicKey"].as_str().unwrap()).unwrap()).unwrap())}))
        .collect();

    let negotiation: Vec<Value> = [(vec![1u8, 2], vec![2u8, 1, 9], 1u8), (vec![2], vec![2], 2)]
        .into_iter()
        .map(|(i, r, c)| json!({"initiator": i, "responder": r, "chosen": c, "transcript": to_hex(&negotiation_transcript(&i, &r, c).unwrap())}))
        .collect();

    let doc = json!({
        "generator": "rust",
        "note": "Generated by examples/gen_vectors.rs. Inputs are fixed byte patterns, never real keys. Suite-1 randomness = X25519 secret || ML-KEM message; suite-2 randomness = ML-KEM message || X25519 secret.",
        "kem": kem, "seal": seals, "signedSeal": signed, "card": cards, "notes": notes, "pairing": pairing,
        "armor": armors, "fingerprint": fingerprints, "negotiation": negotiation,
    });
    let path = format!("{}/tests/vectors/cross-rust.json", env!("CARGO_MANIFEST_DIR"));
    std::fs::write(&path, serde_json::to_string_pretty(&doc).unwrap() + "\n").unwrap();
    println!("wrote tests/vectors/cross-rust.json");
}
