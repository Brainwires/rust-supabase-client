//! Compile-time diagnostics of `#[derive(Table)]` (trybuild UI tests).
//!
//! The expected compiler output lives in `tests/ui/**/*.stderr`; regenerate
//! it with `TRYBUILD=overwrite cargo test -p supabase-client-derive --test
//! derive_ui` after an intentional change, and review the diff. Compiler
//! diagnostics can change between Rust releases, so CI runs this on stable
//! only (the MSRV job checks the libraries, not the tests).

#[test]
fn ui() {
    let t = trybuild::TestCases::new();
    t.compile_fail("tests/ui/fail/*.rs");
    t.pass("tests/ui/pass/*.rs");
}
