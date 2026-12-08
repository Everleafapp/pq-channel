//! Opening boxes must fail cleanly, never panic. Raw input is tried as every kind of box; it is also used as a list
//! of patches (2-byte offset, 1-byte value) on valid boxes of both suites, so the fuzzer reaches decapsulation,
//! the AEAD, unpadding, signature checks and the JSON bodies, not just the length checks.
#![no_main]
use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use pq_channel::card::{CardDetails, CardOptions};
use pq_channel::notes::{NoteSender, PaymentNote};
use pq_channel::*;

struct Fixture {
    kp1: KeyPair,
    kp2: KeyPair,
    signer: SigningKeyPair,
    boxes: Vec<(u8, Vec<u8>)>,
}

static FIX: OnceLock<Fixture> = OnceLock::new();

const ACCEPT: [SuiteId; 2] = [SuiteId::V1Hybrid, SuiteId::XWing];

fn fixture() -> Fixture {
    let kp1 = generate_key_pair(Some(&[1u8; 32])).unwrap();
    let kp2 = SuiteId::XWing.generate_key_pair(Some(&[2u8; 32])).unwrap();
    let signer = generate_signing_key_pair(Some(&[3u8; 32])).unwrap();
    let o1 = SealOptions { context: b"c", pad_block: 32, ..SealOptions::default() };
    let o2 = SealOptions { suite: SuiteId::XWing, ..o1.clone() };
    let card = CardDetails { pan: "4111111111111111".into(), cvv: "123".into(), exp_month: 1, exp_year: 2030, name: None };
    let note = PaymentNote { memo: Some("m".into()), ..PaymentNote::default() };
    let boxes = vec![
        (0, seal(&kp1.public_key, b"hello", &o1).unwrap()),
        (1, seal(&kp2.public_key, b"hello", &o2).unwrap()),
        (2, seal_signed(&kp1.public_key, b"hi", &signer.seed, &o1).unwrap()),
        (3, seal_card_details(&kp1.public_key, &card, &CardOptions { card_id: "c", not_after: Some(10), now: None }).unwrap()),
        (4, seal_note(&kp1.public_key, &note, "b", Some(&signer.seed)).unwrap()),
        (5, seal_note(&kp1.public_key, &note, "b", None).unwrap()),
    ];
    Fixture { kp1, kp2, signer, boxes }
}

fn try_all(f: &Fixture, which: u8, b: &[u8]) {
    let o1 = SealOptions { context: b"c", pad_block: 32, accept: &ACCEPT, ..SealOptions::default() };
    let _ = kind_of(b);
    let _ = suite_of(b);
    match which {
        0 => {
            let _ = open(f.kp1.secret_key.as_ref(), b, &o1);
        }
        1 => {
            let _ = open(f.kp2.secret_key.as_ref(), b, &o1);
        }
        2 => {
            let _ = open_signed(f.kp1.secret_key.as_ref(), &f.kp1.public_key, b, &f.signer.public_key, &o1);
        }
        3 => {
            let _ = open_card_details(f.kp1.secret_key.as_ref(), b, &CardOptions { card_id: "c", not_after: None, now: Some(0) });
        }
        _ => {
            let from = NoteSender { sender_public_key: &f.signer.public_key, recipient_public_key: &f.kp1.public_key };
            let _ = open_note(f.kp1.secret_key.as_ref(), b, "b", Some(from));
            let _ = open_note(f.kp1.secret_key.as_ref(), b, "b", None);
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let f = FIX.get_or_init(fixture);
    for which in 0..5u8 {
        try_all(f, which, data);
    }
    let Some((&sel, patches)) = data.split_first() else { return };
    let (which, original) = &f.boxes[sel as usize % f.boxes.len()];
    let mut b = original.clone();
    for p in patches.chunks_exact(3) {
        let i = u16::from_le_bytes([p[0], p[1]]) as usize;
        if i < b.len() {
            b[i] = p[2];
        }
    }
    if sel & 0x80 != 0 && !patches.is_empty() {
        b.truncate(patches[0] as usize * 8 % (b.len() + 1));
    }
    try_all(f, *which, &b);
    let _ = decapsulate(f.kp1.secret_key.as_ref(), data);
    let _ = SuiteId::XWing.decapsulate(f.kp2.secret_key.as_ref(), data);
    let _ = encapsulate(data);
    let _ = SuiteId::XWing.encapsulate(data);
    let _ = verify(&f.signer.public_key, b"m", data);
});
