//! Pairing offers and answers must be refused cleanly, never panic. Raw input is tried as an offer and an answer;
//! it is also used as patches (2-byte offset, 1-byte value) on a valid offer and a valid answer.
#![no_main]
use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use pq_channel::pairing::{accept_answer, answer_offer, create_offer, decode_offer, AnswerOptions, OfferOptions, PendingOffer};
use pq_channel::*;

struct Fixture {
    pending: PendingOffer,
    device: KeyPair,
    answer: Vec<u8>,
}

static FIX: OnceLock<Fixture> = OnceLock::new();

fn patched(original: &[u8], patches: &[u8], truncate: bool) -> Vec<u8> {
    let mut b = original.to_vec();
    for p in patches.chunks_exact(3) {
        let i = u16::from_le_bytes([p[0], p[1]]) as usize;
        if i < b.len() {
            b[i] = p[2];
        }
    }
    if truncate && !patches.is_empty() {
        b.truncate(patches[0] as usize * 16 % (b.len() + 1));
    }
    b
}

fuzz_target!(|data: &[u8]| {
    let f = FIX.get_or_init(|| {
        let pending = create_offer("fuzz", &OfferOptions { now: Some(1_000), seed: Some(&[3u8; 32]), session_id: Some([4u8; 16]) }).unwrap();
        let device = generate_key_pair(Some(&[5u8; 32])).unwrap();
        let (answer, _) = answer_offer(&pending.bytes, &device, &AnswerOptions { label: "p", now: Some(1_000), ..AnswerOptions::default() }).unwrap();
        Fixture { pending, device, answer }
    });
    let ao = AnswerOptions { now: Some(1_000), expect_code: Some("0000-0000"), ..AnswerOptions::default() };
    let _ = decode_offer(data);
    let _ = answer_offer(data, &f.device, &ao);
    let _ = accept_answer(&f.pending, data, Some(1_000));
    let Some((&sel, patches)) = data.split_first() else { return };
    let truncate = sel & 0x80 != 0;
    if sel & 1 == 0 {
        let offer = patched(&f.pending.bytes, patches, truncate);
        let _ = decode_offer(&offer);
        let _ = answer_offer(&offer, &f.device, &AnswerOptions { now: Some(1_000), ..AnswerOptions::default() });
    } else {
        let answer = patched(&f.answer, patches, truncate);
        if let Ok(mut r) = accept_answer(&f.pending, &answer, Some(1_000)) {
            let _ = r.session.decrypt(patches);
        }
    }
});
