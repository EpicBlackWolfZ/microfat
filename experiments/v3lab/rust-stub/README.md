# Retired Prototype: `experiments/v3lab/rust-stub`

The experimental `microfat-stub-rs` prototype that previously lived here was promoted to the production Cargo workspace under [`rust/`](../../../rust/Cargo.toml) per [ADR-0013](../../../docs/adr/ADR-0013-native-rust-launcher-stubs-and-go-stub-retirement.md) (PR `#569`).

Production Rust crates:
- Core logic (`#![no_std]`, `#![forbid(unsafe_code)]`): [`rust/crates/microfat-stub-core/src/lib.rs`](../../../rust/crates/microfat-stub-core/src/lib.rs)
- Linux runtime & codecs: [`rust/crates/microfat-stub-runtime/src/lib.rs`](../../../rust/crates/microfat-stub-runtime/src/lib.rs)
- Minimal stub binary: [`rust/crates/microfat-stub-minimal/src/main.rs`](../../../rust/crates/microfat-stub-minimal/src/main.rs)
- Full stub binary: [`rust/crates/microfat-stub-full/src/main.rs`](../../../rust/crates/microfat-stub-full/src/main.rs)
