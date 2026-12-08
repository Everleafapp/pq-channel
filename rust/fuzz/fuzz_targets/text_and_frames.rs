//! Text decoders, suite lists, padding and session frames on arbitrary input.
#![no_main]
use libfuzzer_sys::fuzz_target;
use pq_channel::pairing::normalize_code;
use pq_channel::suites::decode_suite_list;
use pq_channel::*;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = core::str::from_utf8(data) {
        let _ = from_base64url(s);
        let _ = from_hex(s);
        let _ = dearmor(ArmorLabel::Box, s);
        let _ = normalize_code(s);
        if let Ok(b) = from_base64url(s) {
            assert_eq!(to_base64url(&b), s, "one value, one encoding");
        }
    }
    let _ = decode_suite_list(data);
    let _ = pad::unpad(data);
    let _ = negotiate(data, data);
    let mut s = Session::new(&[1u8; 32], &[2u8; 32], b"sid").unwrap();
    let _ = s.decrypt(data);
    let _ = s.decrypt(data);
});
