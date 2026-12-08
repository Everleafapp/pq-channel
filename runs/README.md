# Recorded runs

Machine for every run here: Intel Core i9-9980HK (8 cores, 16 threads), 64 GB RAM, macOS, Node 24.14.1,
Rust 1.95.0 (stable) and nightly for `cargo fuzz`. The machine was running other builds at the same time.

## Differential fuzzing, Rust against TypeScript (2026-12-08)

`rust/examples/diff_fuzz.rs` drives `scripts/diff-harness.ts` (see rust/README.md). Each iteration runs every
operation once on both sides with the same random inputs: KEM (both suites, with broken and low-order public keys),
decapsulation of changed encapsulations, seal, open of changed boxes with random accept lists, kinds and contexts,
base64url, armor with JavaScript-only white space, padding, suite lists and negotiation, card boxes, notes (some
signed), typed codes, pairing in both directions with session frames, offer parsing, and ML-DSA verification.
A comparison passes when both sides give the same bytes, or both refuse.

| Run | Seed | Iterations | Comparisons | Differences | File |
|---|---|---|---|---|---|
| 1 | 2 | 2,000 | 36,440 | **30** | `diff-fuzz-1-seed2.summary.json` |
| 2 (after the fix) | 2 | 2,000 | 36,678 | 0 | `diff-fuzz-2-seed2-after-fix.summary.json` |
| 3 | 3 | 5,000 | 91,714 | 0 | `diff-fuzz-3-seed3.summary.json` |
| 4 | 4 | 5,000 | 91,637 | 0 | `diff-fuzz-3-seed4.summary.json` |
| 5 | 5 | 5,000 | 91,485 | 0 | `diff-fuzz-3-seed5.summary.json` |

Total after the fix: 17,000 iterations, 311,514 comparisons, no differences.

**What run 1 found.** All 30 differences (23 in `accept`, 7 in `decodeoffer`) had one cause: a pairing label
starting with U+FEFF (a byte order mark). The TypeScript package decoded UTF-8 with `TextDecoder`, which drops a
leading U+FEFF by default. The initiator then hashed a different label than the responder had sent, so
`acceptAnswer` failed key confirmation, and `decodeOffer` returned a shorter label than the one encoded. The Rust
crate kept the byte. Fixed in TypeScript (`fromUtf8` now passes `ignoreBOM: true`), with a regression test in both
languages, and the rule written into docs/PROTOCOL.md. The summary file for run 1 comes from repeating it against a
copy of the package with the old decoder, to record the per-operation counts. Run 2 is the same seed after the fix,
with no differences.
(Operation counts differ slightly between runs 1 and 2 because later steps depend on whether pairing succeeded.)

## cargo fuzz (libFuzzer), Rust parsers (2026-12-08)

Targets in `rust/fuzz/fuzz_targets`. No crash, panic or timeout in any run.

| Target | Time | Executions | Coverage (edges) | Note |
|---|---|---|---|---|
| `open_box`, first version | 120 s | 6,957,194 | 143 | raw bytes only: almost every input stopped at the length checks |
| `pairing_messages`, first version | 120 s | 13,427,547 | 49 | same problem |
| `text_and_frames` | 120 s | 5,072,638 | 847 | base64url, hex, armor, typed codes, suite lists, padding, frames |
| `open_box`, patch-based | 150 s | 106,567 | 2,212 | raw input also applied as byte patches to valid boxes of both suites, signed boxes, card and note boxes |
| `pairing_messages`, patch-based | 150 s | 300,219 | 1,259 | patches on a valid offer and a valid answer |

The first two targets were rewritten after their first runs showed they never reached decapsulation; only the
patch-based versions are in the repository.
