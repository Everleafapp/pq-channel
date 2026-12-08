//! Checks a cross-language vector file (the layout written by both `scripts/gen-cross-vectors.ts` and
//! `examples/gen_vectors.rs`): every value is recomputed byte for byte, and every box is opened.
#![allow(dead_code)]

use pq_channel::card::{CardDetails, CardOptions};
use pq_channel::hazmat::{seal_card_derand, seal_derand, seal_note_derand_with};
use pq_channel::notes::{NoteSender, PaymentNote};
use pq_channel::pairing::{accept_answer, answer_offer, create_offer, AnswerOptions, OfferOptions};
use pq_channel::suites::negotiation_transcript;
use pq_channel::*;
use serde_json::Value;

pub fn read(name: &str) -> Value {
    let path = format!("{}/tests/vectors/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

pub fn h(v: &Value) -> Vec<u8> {
    from_hex(v.as_str().unwrap()).unwrap()
}

fn arr<const N: usize>(v: &Value) -> [u8; N] {
    h(v).try_into().unwrap()
}

fn suite(v: &Value) -> SuiteId {
    SuiteId::from_byte(v.as_u64().unwrap() as u8).unwrap()
}

fn s(v: &Value) -> String {
    v.as_str().unwrap().to_string()
}

pub fn card_of(c: &Value) -> CardDetails {
    CardDetails {
        pan: s(&c["pan"]),
        cvv: s(&c["cvv"]),
        exp_month: c["expMonth"].as_u64().unwrap() as u32,
        exp_year: c["expYear"].as_u64().unwrap() as u32,
        name: c.get("name").map(s),
    }
}

pub fn note_of(n: &Value) -> PaymentNote {
    PaymentNote {
        memo: n.get("memo").map(s),
        invoice: n.get("invoice").map(s),
        amount: n.get("amount").map(s),
        asset: n.get("asset").map(s),
    }
}

/// Returns the number of individual checks made.
pub fn check_doc(doc: &Value) -> usize {
    let mut checks = 0;
    for k in doc["kem"].as_array().unwrap() {
        let st = suite(&k["suite"]);
        let kp = st.generate_key_pair(Some(&h(&k["seed"]))).unwrap();
        assert_eq!(to_hex(&kp.public_key), k["publicKey"].as_str().unwrap(), "public key");
        let e = st.encapsulate_derand(&kp.public_key, &arr(&k["randomness"])).unwrap();
        assert_eq!(to_hex(&e.enc), k["enc"].as_str().unwrap(), "enc");
        assert_eq!(
            to_hex(e.shared_secret.as_ref()),
            k["sharedSecret"].as_str().unwrap(),
            "shared secret"
        );
        assert_eq!(
            to_hex(st.decapsulate(kp.secret_key.as_ref(), &e.enc).unwrap().as_ref()),
            k["sharedSecret"].as_str().unwrap()
        );
        checks += 4;
    }
    for c in doc["seal"].as_array().unwrap() {
        let st = suite(&c["suite"]);
        let kp = st.generate_key_pair(Some(&h(&c["seed"]))).unwrap();
        let (context, aad) = (h(&c["context"]), h(&c["aad"]));
        let accept = [SuiteId::V1Hybrid, SuiteId::XWing];
        let o = SealOptions {
            context: &context,
            aad: &aad,
            pad_block: c["padBlock"].as_u64().unwrap() as usize,
            suite: st,
            accept: &accept,
        };
        let b = seal_derand(
            &kp.public_key,
            &h(&c["message"]),
            &o,
            c["kind"].as_u64().unwrap() as u8,
            &arr(&c["randomness"]),
        )
        .unwrap();
        assert_eq!(to_hex(&b), c["box"].as_str().unwrap(), "sealed box");
        assert_eq!(open(kp.secret_key.as_ref(), &h(&c["box"]), &o).unwrap(), h(&c["message"]));
        checks += 2;
    }
    for c in doc["signedSeal"].as_array().unwrap() {
        let st = suite(&c["suite"]);
        let kp = st.generate_key_pair(Some(&h(&c["recipientSeed"]))).unwrap();
        let signer = generate_signing_key_pair(Some(&h(&c["signSeed"]))).unwrap();
        assert_eq!(
            to_hex(&signer.public_key),
            c["signPublicKey"].as_str().unwrap(),
            "ML-DSA public key"
        );
        let context = h(&c["context"]);
        let accept = [st];
        let o = SealOptions {
            context: &context,
            suite: st,
            accept: &accept,
            ..SealOptions::default()
        };
        let msg = h(&c["message"]);
        let sealed = h(&c["box"]);
        assert_eq!(
            open_signed(kp.secret_key.as_ref(), &kp.public_key, &sealed, &signer.public_key, &o).unwrap(),
            msg
        );
        // rebuild byte for byte: fixed ML-DSA rnd and fixed KEM randomness
        let payload = [
            b"signed-seal".as_slice(),
            &fingerprint(&kp.public_key).unwrap(),
            &(context.len() as u32).to_be_bytes(),
            &context,
            &msg,
        ]
        .concat();
        let sig = sign::sign_with_rnd(&signer.seed, &payload, &arr(&c["rnd"]));
        let rebuilt = seal_derand(
            &kp.public_key,
            &[sig.as_slice(), &msg].concat(),
            &o,
            suite::kind::SIGNED_SEAL,
            &arr(&c["randomness"]),
        )
        .unwrap();
        assert_eq!(to_hex(&rebuilt), c["box"].as_str().unwrap(), "signed box");
        // a different sender key is refused
        let other = generate_signing_key_pair(Some(&[7u8; 32])).unwrap();
        assert!(open_signed(kp.secret_key.as_ref(), &kp.public_key, &sealed, &other.public_key, &o).is_err());
        checks += 4;
    }
    for c in doc["card"].as_array().unwrap() {
        let kp = generate_key_pair(Some(&h(&c["seed"]))).unwrap();
        let card = card_of(&c["card"]);
        let card_id = c["cardId"].as_str().unwrap();
        let o = CardOptions {
            card_id,
            not_after: c["notAfter"].as_u64(),
            now: c["now"].as_u64(),
        };
        let b = seal_card_derand(&kp.public_key, &card, &o, &arr(&c["randomness"])).unwrap();
        assert_eq!(to_hex(&b), c["box"].as_str().unwrap(), "card box");
        assert!(open_card_details(kp.secret_key.as_ref(), &b, &o).unwrap() == card);
        let late = CardOptions {
            now: Some(c["notAfter"].as_u64().unwrap() + 1),
            ..o.clone()
        };
        assert!(open_card_details(kp.secret_key.as_ref(), &b, &late).is_err(), "expired box refused");
        checks += 3;
    }
    for c in doc["notes"].as_array().unwrap() {
        let kp = generate_key_pair(Some(&h(&c["seed"]))).unwrap();
        let note = note_of(&c["note"]);
        let binding = c["binding"].as_str().unwrap();
        let sealed = h(&c["box"]);
        let (from, sign_with);
        let (seed_arr, rnd_arr);
        if c.get("signSeed").is_some() {
            seed_arr = arr::<32>(&c["signSeed"]);
            rnd_arr = arr::<32>(&c["rnd"]);
            from = Some(NoteSender {
                sender_public_key: c["signPublicKey"].as_str().map(|x| from_hex(x).unwrap()).unwrap().leak(),
                recipient_public_key: &kp.public_key,
            });
            sign_with = Some((&seed_arr, &rnd_arr));
        } else {
            from = None;
            sign_with = None;
        }
        assert_eq!(open_note(kp.secret_key.as_ref(), &sealed, binding, from).unwrap(), note);
        let b = seal_note_derand_with(&kp.public_key, &note, binding, sign_with, &arr(&c["randomness"])).unwrap();
        assert_eq!(to_hex(&b), c["box"].as_str().unwrap(), "note box");
        assert!(open_note(kp.secret_key.as_ref(), &sealed, "another:binding", from).is_err());
        checks += 3;
    }
    for c in doc["pairing"].as_array().unwrap() {
        let offer_seed = h(&c["offerSeed"]);
        let now = c["now"].as_u64().unwrap();
        let pending = create_offer(
            c["offerLabel"].as_str().unwrap(),
            &OfferOptions {
                now: c["createdAt"].as_u64(),
                seed: Some(&offer_seed),
                session_id: Some(arr(&c["sessionId"])),
            },
        )
        .unwrap();
        assert_eq!(to_hex(&pending.bytes), c["offer"].as_str().unwrap(), "offer");
        assert_eq!(pending.code, c["code"].as_str().unwrap());
        let device = generate_key_pair(Some(&h(&c["deviceSeed"]))).unwrap();
        let r = arr::<64>(&c["randomness"]);
        let ao = AnswerOptions {
            label: c["answerLabel"].as_str().unwrap(),
            now: Some(now),
            expect_code: Some(&pending.code.to_lowercase()),
            randomness: Some(&r),
        };
        let (answer, mut resp) = answer_offer(&h(&c["offer"]), &device, &ao).unwrap();
        assert_eq!(to_hex(&answer), c["answer"].as_str().unwrap(), "answer");
        assert_eq!(resp.sas, c["sas"].as_str().unwrap());
        let mut init = accept_answer(&pending, &h(&c["answer"]), Some(now)).unwrap();
        assert_eq!(init.sas, resp.sas);
        assert_eq!(init.peer_label, c["answerLabel"].as_str().unwrap());
        assert_eq!(init.peer_public_key, device.public_key);
        // replay the frames on fresh sessions on both sides, then check they decrypt on the other side
        let (_, mut resp2) = answer_offer(&h(&c["offer"]), &device, &ao).unwrap();
        let mut init2 = accept_answer(&pending, &answer, Some(now)).unwrap();
        for f in c["frames"].as_array().unwrap() {
            let pt = h(&f["plaintext"]);
            let frame = h(&f["frame"]);
            if f["dir"] == "i2r" {
                assert_eq!(to_hex(&init.session.encrypt(&pt).unwrap()), f["frame"].as_str().unwrap(), "frame");
                assert_eq!(resp2.session.decrypt(&frame).unwrap(), pt);
            } else {
                assert_eq!(to_hex(&resp.session.encrypt(&pt).unwrap()), f["frame"].as_str().unwrap(), "frame");
                assert_eq!(init2.session.decrypt(&frame).unwrap(), pt);
            }
            checks += 2;
        }
        let mut bad = answer.clone();
        bad[100] ^= 1;
        assert!(accept_answer(&pending, &bad, Some(now)).is_err(), "changed answer refused");
        checks += 6;
    }
    for c in doc["armor"].as_array().unwrap() {
        let label = match c["label"].as_str().unwrap() {
            "everleaf-pk" => ArmorLabel::PublicKey,
            "everleaf-box" => ArmorLabel::Box,
            "everleaf-card" => ArmorLabel::Card,
            "everleaf-note" => ArmorLabel::Note,
            "everleaf-pair" => ArmorLabel::Pair,
            "everleaf-answer" => ArmorLabel::Answer,
            "everleaf-sigpk" => ArmorLabel::SigningPublicKey,
            other => panic!("unknown label {other}"),
        };
        assert_eq!(armor(label, &h(&c["bytes"])), c["text"].as_str().unwrap());
        assert_eq!(
            dearmor(label, &format!(" {}\n", c["text"].as_str().unwrap())).unwrap(),
            h(&c["bytes"])
        );
        checks += 2;
    }
    for c in doc["fingerprint"].as_array().unwrap() {
        assert_eq!(
            to_hex(&fingerprint(&h(&c["publicKey"])).unwrap()),
            c["fingerprint"].as_str().unwrap()
        );
        checks += 1;
    }
    for c in doc["negotiation"].as_array().unwrap() {
        let ids = |v: &Value| v.as_array().unwrap().iter().map(|x| x.as_u64().unwrap() as u8).collect::<Vec<_>>();
        let (i, r) = (ids(&c["initiator"]), ids(&c["responder"]));
        let chosen = c["chosen"].as_u64().unwrap() as u8;
        assert_eq!(negotiate(&i, &r).unwrap().byte(), chosen);
        assert_eq!(
            to_hex(&negotiation_transcript(&i, &r, chosen).unwrap()),
            c["transcript"].as_str().unwrap()
        );
        checks += 2;
    }
    checks
}
