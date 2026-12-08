# CI

`github-actions.yml` is the GitHub Actions workflow for this repository: build, the full test suite (NIST and RFC
vectors included) on Node 20.19, 22 and 24, and every example; and for the Rust crate, rustfmt, clippy, its tests
(including the cross-language vectors), `cargo package`, and a short differential fuzz run against the TypeScript
package.

To enable it, copy it to `.github/workflows/ci.yml` and push from an account (or a token with the `workflow` scope)
that may change workflows:

```sh
mkdir -p .github/workflows && git mv ci/github-actions.yml .github/workflows/ci.yml
```

Locally, the same checks are:

```sh
npm ci && npm run build && npm test && for f in examples/*.mjs; do node "$f"; done
cd rust && cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test
cargo run --release --example diff_fuzz -- --iterations 300 --seed 1
```
