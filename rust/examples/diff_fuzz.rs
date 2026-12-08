//! Differential fuzzing, Rust against TypeScript.
//!
//! Starts the TypeScript harness (`node build/scripts/diff-harness.js`, built by `npm test` in the repository root),
//! generates random inputs from a seeded generator, runs every operation on both sides and compares the answers:
//! the same bytes, or an error on both sides. Inputs lean towards the edges: low-order X25519 points, flipped bits,
//! truncation, wrong suites and kinds, JavaScript-only white space, byte order marks, case-mapping letters, control
//! characters in JSON strings, lengths at the limits.
//!
//! ```text
//! cargo run --release --example diff_fuzz -- --iterations 2000 --seed 1 --harness ../build/scripts/diff-harness.js
//! ```
//! Prints one JSON summary line; exits 1 if any answer differed.
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use pq_channel::card::{CardDetails, CardOptions};
use pq_channel::hazmat::{seal_card_derand, seal_derand, seal_note_derand_with};
use pq_channel::notes::{NoteSender, PaymentNote};
use pq_channel::pairing::{accept_answer, answer_offer, create_offer, decode_offer, normalize_code, AnswerOptions, OfferOptions};
use pq_channel::suites::{decode_suite_list, negotiation_transcript};
use pq_channel::*;
use serde_json::{json, Value};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        // splitmix64
        self.0 = self.0.wrapping_add(0x9e3779b97f4a7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn chance(&mut self, pct: usize) -> bool {
        self.below(100) < pct
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
    fn rbytes(&mut self, max: usize) -> Vec<u8> {
        let n = self.below(max);
        self.bytes(n)
    }
    fn string_maybe_long(&mut self, pct: usize, long: usize, short: usize) -> String {
        let max = if self.chance(pct) { long } else { short };
        self.string(max)
    }
    fn arr<const N: usize>(&mut self) -> [u8; N] {
        core::array::from_fn(|_| self.next() as u8)
    }
    fn pick<'a, T>(&mut self, xs: &'a [T]) -> &'a T {
        &xs[self.below(xs.len())]
    }
    /// A string from a pool of awkward characters.
    fn string(&mut self, max: usize) -> String {
        const POOL: &[char] = &[
            'a', 'Z', '0', '9', '-', '_', '.', ':', '/', '"', '\\', '\u{0}', '\u{1}', '\u{8}', '\t', '\n', '\u{b}', '\u{c}', '\r',
            '\u{1f}', '\u{7f}', ' ', '\u{a0}', '\u{85}', '\u{1680}', '\u{2000}', '\u{200a}', '\u{2028}', '\u{2029}', '\u{202f}',
            '\u{205f}', '\u{3000}', '\u{feff}', 'é', 'ü', 'ß', 'ı', 'ſ', 'ﬀ', 'İ', 'ǅ', '\u{301}', '名', 'ж', '✓', '🌿', '𝔸', '$', '%',
            '<', '\u{fffd}',
        ];
        let n = self.below(max + 1);
        (0..n).map(|_| *self.pick(POOL)).collect()
    }
    fn mutate(&mut self, b: &mut Vec<u8>) {
        match self.below(5) {
            0 if !b.is_empty() => {
                let i = self.below(b.len());
                b[i] ^= 1 << self.below(8);
            }
            1 if !b.is_empty() => {
                let n = self.below(b.len());
                b.truncate(n);
            }
            2 => b.push(self.next() as u8),
            3 if b.len() > 2 => {
                let i = self.below(2);
                b[i] = self.below(6) as u8;
            }
            _ if !b.is_empty() => {
                let i = self.below(b.len());
                b[i] = self.next() as u8;
            }
            _ => {}
        }
    }
}

struct Harness {
    _child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl Harness {
    fn start(path: &str) -> Self {
        let mut child = Command::new("node")
            .arg(path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("node harness");
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        Self {
            _child: child,
            stdin,
            stdout,
        }
    }
    fn call(&mut self, req: Value) -> Value {
        // Node's readline also ends lines at U+2028 and U+2029, so those are sent escaped.
        let line = req.to_string().replace('\u{2028}', "\\u2028").replace('\u{2029}', "\\u2029");
        writeln!(self.stdin, "{line}").unwrap();
        self.stdin.flush().unwrap();
        let mut line = String::new();
        self.stdout.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap()
    }
}

fn hx(b: &[u8]) -> String {
    to_hex(b)
}

/// The Rust result in the harness's answer shape.
fn ok(v: Value) -> Value {
    let mut v = v;
    v["ok"] = json!(true);
    v
}
fn err() -> Value {
    json!({"ok": false})
}
fn res<T>(r: Result<T>, f: impl FnOnce(T) -> Value) -> Value {
    match r {
        Ok(x) => ok(f(x)),
        Err(_) => err(),
    }
}

/// Compare the Rust and TypeScript answers: both errors, or equal on every key the Rust side gives.
fn same(rust: &Value, ts: &Value) -> bool {
    if rust["ok"] != ts["ok"] {
        return false;
    }
    if rust["ok"] == false {
        return true;
    }
    rust.as_object().unwrap().iter().all(|(k, v)| ts.get(k) == Some(v))
}

fn suite_of_byte(b: u8) -> SuiteId {
    SuiteId::from_byte(b).unwrap()
}

fn card_json(c: &CardDetails) -> Value {
    let mut v = json!({"pan": c.pan, "cvv": c.cvv, "expMonth": c.exp_month, "expYear": c.exp_year});
    if let Some(n) = &c.name {
        v["name"] = json!(n);
    }
    v
}

fn note_json(n: &PaymentNote) -> Value {
    let mut v = json!({});
    for (k, x) in [
        ("memo", &n.memo),
        ("invoice", &n.invoice),
        ("amount", &n.amount),
        ("asset", &n.asset),
    ] {
        if let Some(x) = x {
            v[k] = json!(x);
        }
    }
    v
}

fn random_card(r: &mut Rng) -> CardDetails {
    let pans = [
        "4111111111111111",
        "5555555555554444",
        "378282246310005",
        "4111111111111112",
        "41111111111",
        "4111 1111 1111 1111",
        "0000000000000000000",
        "79927398713",
    ];
    let cvvs = ["123", "1234", "12", "12345", "abc", "000"];
    CardDetails {
        pan: if r.chance(10) { r.string(20) } else { r.pick(&pans).to_string() },
        cvv: r.pick(&cvvs).to_string(),
        exp_month: if r.chance(85) { 1 + r.below(12) as u32 } else { r.below(20) as u32 },
        exp_year: if r.chance(85) {
            2000 + r.below(100) as u32
        } else {
            1990 + r.below(130) as u32
        },
        name: if r.chance(60) {
            let max = if r.chance(10) { 80 } else { 20 };
            Some(r.string(max))
        } else {
            None
        },
    }
}

fn random_note(r: &mut Rng) -> PaymentNote {
    let invoices = [
        "https://example.com/i/1",
        "https://",
        "http://example.com",
        "https://a b",
        "https://a\u{feff}b",
        "https://a\u{85}b",
        "https://ok/\u{2028}",
    ];
    let amounts = ["1", "1.5", "0.001", "1.", ".5", "-1", "1e3", "１", "12345678901234567890.1"];
    let assets = ["USDC", "SOL", "$WIF", "a.b-c", "", "TOO_LONG_TICKER_X", "ÜSD", "BTC "];
    PaymentNote {
        memo: r.chance(70).then(|| {
            if r.chance(5) {
                "m".repeat(2000 + r.below(60))
            } else {
                r.string(40)
            }
        }),
        invoice: r.chance(40).then(|| {
            if r.chance(20) {
                format!("https://{}", r.string(10))
            } else {
                r.pick(&invoices).to_string()
            }
        }),
        amount: r.chance(40).then(|| r.pick(&amounts).to_string()),
        asset: r.chance(40).then(|| r.pick(&assets).to_string()),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let arg = |name: &str, def: &str| {
        args.iter()
            .position(|a| a == name)
            .map(|i| args[i + 1].clone())
            .unwrap_or_else(|| def.to_string())
    };
    let iterations: usize = arg("--iterations", "500").parse().unwrap();
    let seed: u64 = arg("--seed", "1").parse().unwrap();
    let harness = arg("--harness", "../build/scripts/diff-harness.js");
    let mut ts = Harness::start(&harness);
    let mut r = Rng(seed);
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    let mut mismatches = 0usize;
    let mut mismatched: BTreeMap<&str, usize> = BTreeMap::new();
    let mut report = |op: &'static str, req: &Value, rust: &Value, tsv: &Value, counts: &mut BTreeMap<&str, usize>| {
        *counts.entry(op).or_default() += 1;
        if !same(rust, tsv) {
            mismatches += 1;
            *mismatched.entry(op).or_default() += 1;
            if mismatches <= 100 {
                eprintln!("MISMATCH {op}\n  request: {req}\n  rust: {rust}\n  ts:   {tsv}");
            }
        }
    };

    for it in 0..iterations {
        if it % 200 == 0 {
            ts.call(json!({"op": "reset"}));
        }
        // 1. KEM, both suites, with sometimes-broken public keys
        {
            let sb = 1 + r.below(2) as u8;
            let st = suite_of_byte(sb);
            let seed: [u8; 32] = r.arr();
            let randomness: [u8; 64] = r.arr();
            let kp = st.generate_key_pair(Some(&seed)).unwrap();
            let mut pk = kp.public_key.clone();
            let mut req = json!({"op": "kem", "suite": sb, "seed": hx(&seed), "randomness": hx(&randomness)});
            if r.chance(30) {
                match r.below(3) {
                    0 => pk = r.bytes(1216),
                    1 => {
                        let x = if sb == 1 { 0..32 } else { 1184..1216 };
                        let lows: [[u8; 32]; 3] = [
                            [0; 32],
                            {
                                let mut a = [0u8; 32];
                                a[0] = 1;
                                a
                            },
                            {
                                let mut a = [0xffu8; 32];
                                a[0] = 0xec;
                                a[31] = 0x7f;
                                a
                            },
                        ];
                        let low = lows[r.below(lows.len())];
                        pk[x].copy_from_slice(&low);
                    }
                    _ => r.mutate(&mut pk),
                }
                req["pk"] = json!(hx(&pk));
            }
            let rust = res(
                st.encapsulate_derand(&pk, &randomness),
                |e| json!({"pk": hx(&kp.public_key), "enc": hx(&e.enc), "ss": hx(e.shared_secret.as_ref())}),
            );
            let t = ts.call(req.clone());
            report("kem", &req, &rust, &t, &mut counts);

            // decapsulation of a changed encapsulation
            let mut enc = st.encapsulate_derand(&kp.public_key, &randomness).unwrap().enc;
            if r.chance(70) {
                r.mutate(&mut enc);
            }
            if r.chance(10) {
                let x = if sb == 1 { 0..32 } else { 1088..1120 };
                if enc.len() == 1120 {
                    enc[x].fill(0);
                }
            }
            let req = json!({"op": "decap", "suite": sb, "seed": hx(&seed), "enc": hx(&enc)});
            let rust = res(st.decapsulate(&seed, &enc), |ss| json!({"ss": hx(ss.as_ref())}));
            let t = ts.call(req.clone());
            report("decap", &req, &rust, &t, &mut counts);
        }
        // 2. seal and open (with changed boxes, kinds, accept lists, contexts)
        {
            let sb = 1 + r.below(2) as u8;
            let st = suite_of_byte(sb);
            let seed: [u8; 32] = r.arr();
            let randomness: [u8; 64] = r.arr();
            let kp = st.generate_key_pair(Some(&seed)).unwrap();
            let msg = r.rbytes(300);
            let context = r.rbytes(40);
            let aad = r.rbytes(20);
            let pad_block = if r.chance(50) {
                0
            } else if r.chance(5) {
                70_000
            } else {
                1 + r.below(300)
            };
            let kind = if r.chance(80) { 1 } else { *r.pick(&[2u8, 3, 4, 0x10, 0xff]) };
            let o = SealOptions {
                context: &context,
                aad: &aad,
                pad_block,
                suite: st,
                ..SealOptions::default()
            };
            let req = json!({"op": "seal", "suite": sb, "seed": hx(&seed), "randomness": hx(&randomness), "msg": hx(&msg), "context": hx(&context), "aad": hx(&aad), "padBlock": pad_block, "kind": kind});
            let sealed = seal_derand(&kp.public_key, &msg, &o, kind, &randomness);
            let rust = res(sealed.clone(), |b| json!({"box": hx(&b)}));
            let t = ts.call(req.clone());
            report("seal", &req, &rust, &t, &mut counts);

            if let Ok(mut b) = sealed {
                if r.chance(50) {
                    r.mutate(&mut b);
                }
                let accept_ids: Vec<u8> = match r.below(4) {
                    0 => vec![1],
                    1 => vec![1, 2],
                    2 => vec![2],
                    _ => vec![],
                };
                let accept: Vec<SuiteId> = accept_ids.iter().map(|&b| suite_of_byte(b)).collect();
                let open_kind = if r.chance(90) { kind } else { 1 + r.below(4) as u8 };
                let ctx2 = if r.chance(90) { context.clone() } else { r.bytes(3) };
                let pad2 = if r.chance(90) { pad_block } else { 0 };
                let oo = SealOptions {
                    context: &ctx2,
                    aad: &aad,
                    pad_block: pad2,
                    suite: st,
                    accept: &accept,
                };
                let req = json!({"op": "open", "seed": hx(&seed), "box": hx(&b), "kind": open_kind, "context": hx(&ctx2), "aad": hx(&aad), "padBlock": pad2, "accept": accept_ids});
                let rust = res(
                    pq_channel::hazmat::open_kind(&seed, &b, &oo, open_kind),
                    |pt| json!({"pt": hx(&pt)}),
                );
                let t = ts.call(req.clone());
                report("open", &req, &rust, &t, &mut counts);
            }
        }
        // 3. text encodings
        {
            let b = r.rbytes(40);
            let req = json!({"op": "b64enc", "bytes": hx(&b)});
            report(
                "b64enc",
                &req,
                &ok(json!({"s": to_base64url(&b)})),
                &ts.call(req.clone()),
                &mut counts,
            );

            let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_+/=. ";
            let n = r.below(12);
            let s: String = (0..n)
                .map(|_| {
                    if r.chance(95) {
                        alphabet[r.below(64)] as char
                    } else {
                        *r.pick(&alphabet[64..]) as char
                    }
                })
                .collect();
            let req = json!({"op": "b64dec", "s": s});
            report(
                "b64dec",
                &req,
                &res(from_base64url(&s), |b| json!({"bytes": hx(&b)})),
                &ts.call(req.clone()),
                &mut counts,
            );

            let labels = [
                ArmorLabel::PublicKey,
                ArmorLabel::Box,
                ArmorLabel::Card,
                ArmorLabel::Note,
                ArmorLabel::Pair,
                ArmorLabel::Answer,
                ArmorLabel::SigningPublicKey,
            ];
            let label = *r.pick(&labels);
            let body = armor(if r.chance(90) { label } else { *r.pick(&labels) }, &b);
            let ws = |r: &mut Rng| -> String {
                r.string(3)
                    .chars()
                    .filter(|c| c.is_whitespace() || *c == '\u{feff}' || *c == '\u{85}')
                    .collect()
            };
            let text = format!("{}{}{}", ws(&mut r), body, ws(&mut r));
            let req = json!({"op": "dearmor", "label": label.as_str(), "text": text});
            report(
                "dearmor",
                &req,
                &res(dearmor(label, &text), |b| json!({"bytes": hx(&b)})),
                &ts.call(req.clone()),
                &mut counts,
            );

            let block = if r.chance(5) { 0 } else { 1 + r.below(70) };
            let msg = r.rbytes(80);
            let req = json!({"op": "pad", "msg": hx(&msg), "block": block});
            report(
                "pad",
                &req,
                &res(pad::pad(&msg, block), |p| json!({"out": hx(&p)})),
                &ts.call(req.clone()),
                &mut counts,
            );
            let mut padded = pad::pad(&msg, 1 + r.below(40)).unwrap();
            if r.chance(40) {
                r.mutate(&mut padded);
            }
            let req = json!({"op": "unpad", "bytes": hx(&padded)});
            report(
                "unpad",
                &req,
                &res(pad::unpad(&padded), |p| json!({"out": hx(p)})),
                &ts.call(req.clone()),
                &mut counts,
            );
        }
        // 4. suite lists and negotiation
        {
            let raw: Vec<u8> = (0..r.below(5)).map(|_| r.below(5) as u8).collect();
            let req = json!({"op": "suitelist", "bytes": hx(&raw)});
            report(
                "suitelist",
                &req,
                &res(decode_suite_list(&raw), |ids| json!({"ids": ids})),
                &ts.call(req.clone()),
                &mut counts,
            );
            let ours: Vec<u8> = (0..r.below(4)).map(|_| r.below(4) as u8).collect();
            let theirs: Vec<u8> = (0..r.below(4)).map(|_| 1 + r.below(4) as u8).collect();
            let rust = match negotiate(&ours, &theirs).and_then(|c| Ok((c, negotiation_transcript(&ours, &theirs, c.byte())?))) {
                Ok((c, t)) => ok(json!({"chosen": c.byte(), "transcript": hx(&t)})),
                Err(_) => err(),
            };
            let req = json!({"op": "negotiate", "ours": ours, "theirs": theirs});
            report("negotiate", &req, &rust, &ts.call(req.clone()), &mut counts);
        }
        // 5. card boxes
        {
            let seed: [u8; 32] = r.arr();
            let kp = generate_key_pair(Some(&seed)).unwrap();
            let randomness: [u8; 64] = r.arr();
            let card = random_card(&mut r);
            let card_id = if r.chance(5) { "x".repeat(129) } else { r.string(12) };
            let not_after = 1_700_000_000 + r.below(1_000_000) as u64;
            let o = CardOptions {
                card_id: &card_id,
                not_after: Some(not_after),
                now: None,
            };
            let req = json!({"op": "card", "seed": hx(&seed), "randomness": hx(&randomness), "card": card_json(&card), "cardId": card_id, "notAfter": not_after});
            let sealed = seal_card_derand(&kp.public_key, &card, &o, &randomness);
            report(
                "card",
                &req,
                &res(sealed.clone(), |b| json!({"box": hx(&b)})),
                &ts.call(req.clone()),
                &mut counts,
            );
            if let Ok(mut b) = sealed {
                if r.chance(20) {
                    r.mutate(&mut b);
                }
                let now = if r.chance(70) {
                    not_after - r.below(100) as u64
                } else {
                    not_after + r.below(3) as u64
                };
                let oo = CardOptions {
                    card_id: &card_id,
                    not_after: None,
                    now: Some(now),
                };
                let req = json!({"op": "opencard", "seed": hx(&seed), "box": hx(&b), "cardId": card_id, "now": now});
                report(
                    "opencard",
                    &req,
                    &res(open_card_details(&seed, &b, &oo), |c| json!({"card": card_json(&c)})),
                    &ts.call(req.clone()),
                    &mut counts,
                );
            }
        }
        // 6. notes (sometimes signed)
        {
            let seed: [u8; 32] = r.arr();
            let kp = generate_key_pair(Some(&seed)).unwrap();
            let randomness: [u8; 64] = r.arr();
            let note = random_note(&mut r);
            let binding = if r.chance(5) { "b".repeat(257) } else { r.string(16) };
            let signed = r.chance(15);
            let sign_seed: [u8; 32] = r.arr();
            let rnd: [u8; 32] = r.arr();
            let mut req =
                json!({"op": "note", "seed": hx(&seed), "randomness": hx(&randomness), "note": note_json(&note), "binding": binding});
            if signed {
                req["signSeed"] = json!(hx(&sign_seed));
                req["rnd"] = json!(hx(&rnd));
            }
            let sealed = seal_note_derand_with(&kp.public_key, &note, &binding, signed.then_some((&sign_seed, &rnd)), &randomness);
            report(
                "note",
                &req,
                &res(sealed.clone(), |b| json!({"box": hx(&b)})),
                &ts.call(req.clone()),
                &mut counts,
            );
            if let Ok(mut b) = sealed {
                if r.chance(20) {
                    r.mutate(&mut b);
                }
                let sign_pk = generate_signing_key_pair(Some(&sign_seed)).unwrap().public_key;
                let check_sender = signed && r.chance(90);
                let from = check_sender.then_some(NoteSender {
                    sender_public_key: &sign_pk,
                    recipient_public_key: &kp.public_key,
                });
                let mut req = json!({"op": "opennote", "seed": hx(&seed), "box": hx(&b), "binding": binding});
                if check_sender {
                    req["signPk"] = json!(hx(&sign_pk));
                }
                report(
                    "opennote",
                    &req,
                    &res(open_note(&seed, &b, &binding, from), |n| json!({"note": note_json(&n)})),
                    &ts.call(req.clone()),
                    &mut counts,
                );
            }
        }
        // 7. typed codes
        {
            let pool = [
                "0", "1", "A", "z", "o", "O", "i", "I", "l", "L", "u", "U", "-", " ", "\u{feff}", "\u{85}", "\u{a0}", "ı", "ſ", "ß", "ﬀ",
                "İ", "ǅ", "k", "\u{212a}",
            ];
            let typed: String = (0..r.below(12)).map(|_| *r.pick(&pool)).collect();
            let req = json!({"op": "code", "typed": typed});
            report(
                "code",
                &req,
                &ok(json!({"code": normalize_code(&typed)})),
                &ts.call(req.clone()),
                &mut counts,
            );
        }
        // 8. pairing in both directions, plus session frames
        if it % 2 == 0 {
            let offer_seed: [u8; 32] = r.arr();
            let session_id: [u8; 16] = r.arr();
            let created_at = 1_700_000_000 + r.below(1000) as u64;
            let offer_label = r.string_maybe_long(10, 40, 10);
            let device_seed: [u8; 32] = r.arr();
            let device = generate_key_pair(Some(&device_seed)).unwrap();
            let randomness: [u8; 64] = r.arr();
            let answer_label = r.string_maybe_long(10, 40, 10);
            let now = created_at
                + if r.chance(90) {
                    r.below(300) as u64
                } else {
                    290 + r.below(20) as u64
                };
            let rust_offer = create_offer(
                &offer_label,
                &OfferOptions {
                    now: Some(created_at),
                    seed: Some(&offer_seed),
                    session_id: Some(session_id),
                },
            );
            let req =
                json!({"op": "offer", "label": offer_label, "now": created_at, "seed": hx(&offer_seed), "sessionId": hx(&session_id)});
            let t_offer = ts.call(req.clone());
            report(
                "offer",
                &req,
                &res(
                    rust_offer.as_ref().map_err(Clone::clone),
                    |p| json!({"bytes": hx(&p.bytes), "code": p.code}),
                ),
                &t_offer,
                &mut counts,
            );
            if let Ok(pending) = rust_offer {
                let expect = r.chance(30).then(|| {
                    if r.chance(80) {
                        pending.code.to_lowercase().replace('-', " ")
                    } else {
                        "0000-0000".to_string()
                    }
                });
                // TypeScript offer -> Rust answer -> TypeScript accept
                let ao = AnswerOptions {
                    label: &answer_label,
                    now: Some(now),
                    expect_code: expect.as_deref(),
                    randomness: Some(&randomness),
                };
                let rust_answer = answer_offer(&pending.bytes, &device, &ao);
                let req = json!({"op": "answer", "offer": hx(&pending.bytes), "deviceSeed": hx(&device_seed), "label": answer_label, "now": now, "expectCode": expect, "randomness": hx(&randomness)});
                let t_answer = ts.call(req.clone());
                report(
                    "answer",
                    &req,
                    &res(
                        rust_answer.as_ref().map_err(Clone::clone),
                        |(a, p)| json!({"answer": hx(a), "sas": p.sas, "peerPk": hx(&p.peer_public_key)}),
                    ),
                    &t_answer,
                    &mut counts,
                );
                if let Ok((mut answer, resp)) = rust_answer {
                    if r.chance(15) {
                        r.mutate(&mut answer);
                    }
                    let accept_now = if r.chance(90) { now } else { created_at + 301 };
                    let rust_acc = accept_answer(&pending, &answer, Some(accept_now));
                    let req = json!({"op": "accept", "id": t_offer["id"], "answer": hx(&answer), "now": accept_now});
                    let t_acc = ts.call(req.clone());
                    report(
                        "accept",
                        &req,
                        &res(
                            rust_acc.as_ref().map_err(Clone::clone),
                            |p| json!({"sas": p.sas, "peerPk": hx(&p.peer_public_key), "peerLabel": p.peer_label}),
                        ),
                        &t_acc,
                        &mut counts,
                    );
                    // frames: Rust responder <-> TypeScript initiator
                    if let (Ok(mut init), true) = (rust_acc, t_acc["ok"] == true) {
                        let mut resp = resp;
                        let t_init = t_acc["id"].clone();
                        let t_resp = t_answer["id"].clone();
                        let mut sent: Vec<Vec<u8>> = vec![];
                        for _ in 0..1 + r.below(4) {
                            let pt = r.rbytes(50);
                            // Rust initiator and TS initiator encrypt the same frame
                            let f = init.session.encrypt(&pt).unwrap();
                            let req = json!({"op": "enc", "id": t_init, "pt": hx(&pt)});
                            report("frame-enc", &req, &ok(json!({"frame": hx(&f)})), &ts.call(req.clone()), &mut counts);
                            sent.push(f);
                        }
                        for _ in 0..1 + r.below(4) {
                            let mut f = r.pick(&sent).clone();
                            if r.chance(20) {
                                r.mutate(&mut f);
                            }
                            let req = json!({"op": "dec", "id": t_resp, "frame": hx(&f)});
                            report(
                                "frame-dec",
                                &req,
                                &res(resp.session.decrypt(&f), |pt| json!({"pt": hx(&pt)})),
                                &ts.call(req.clone()),
                                &mut counts,
                            );
                        }
                    }
                }
            }
            // offer parsing on changed bytes
            let mut ob = hx(&[]);
            if let Some(b) = t_offer["bytes"].as_str() {
                let mut v = from_hex(b).unwrap();
                r.mutate(&mut v);
                ob = hx(&v);
            }
            let bytes = from_hex(&ob).unwrap();
            let req = json!({"op": "decodeoffer", "bytes": ob});
            report(
                "decodeoffer",
                &req,
                &res(
                    decode_offer(&bytes),
                    |o| json!({"sessionId": hx(&o.session_id), "createdAt": o.created_at, "label": o.label, "pk": hx(&o.public_key)}),
                ),
                &ts.call(req.clone()),
                &mut counts,
            );
        }
        // 9. signatures: TypeScript verifies (possibly changed) Rust signatures
        if it % 5 == 0 {
            let s = generate_signing_key_pair(Some(&r.arr::<32>())).unwrap();
            let msg = r.rbytes(64);
            let mut sig = sign::sign_with_rnd(&s.seed, &msg, &r.arr());
            if r.chance(50) {
                r.mutate(&mut sig);
            }
            let req = json!({"op": "verify", "pk": hx(&s.public_key), "msg": hx(&msg), "sig": hx(&sig)});
            report(
                "verify",
                &req,
                &ok(json!({"valid": verify(&s.public_key, &msg, &sig)})),
                &ts.call(req.clone()),
                &mut counts,
            );
            let req = json!({"op": "signpk", "seed": hx(&s.seed[..])});
            report(
                "signpk",
                &req,
                &ok(json!({"pk": hx(&s.public_key)})),
                &ts.call(req.clone()),
                &mut counts,
            );
        }
    }
    let total: usize = counts.values().sum();
    println!(
        "{}",
        json!({"seed": seed, "iterations": iterations, "comparisons": total, "mismatches": mismatches, "mismatches_per_op": mismatched, "per_op": counts})
    );
    if mismatches > 0 {
        std::process::exit(1);
    }
}
