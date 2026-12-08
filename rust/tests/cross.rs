//! The cross-language vectors: made by the TypeScript package (cross-ts.json) and by this crate (cross-rust.json).
//! Both files are checked here, and both are checked by the TypeScript tests too.
mod common;

#[test]
fn vectors_made_by_typescript() {
    let doc = common::read("cross-ts.json");
    assert_eq!(doc["generator"], "typescript");
    let n = common::check_doc(&doc);
    assert!(n > 60, "only {n} checks");
}

#[test]
fn vectors_made_by_rust() {
    let doc = common::read("cross-rust.json");
    assert_eq!(doc["generator"], "rust");
    let n = common::check_doc(&doc);
    assert!(n > 60, "only {n} checks");
}
