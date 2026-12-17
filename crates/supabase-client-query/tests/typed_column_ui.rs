//! Compile-time diagnostics of `Column<T, V>` typed filter markers (trybuild UI tests).
//!
//! Proves that:
//! - Valid column markers matching the builder's `Table` and value type compile cleanly.
//! - Passing a mismatched value type to `.eq(col, ...)` fails to compile.
//! - Passing a column marker from another `Table` fails to compile.

#[test]
fn typed_column_ui() {
    let t = trybuild::TestCases::new();
    t.pass("tests/ui/pass/*.rs");
    t.compile_fail("tests/ui/fail/*.rs");
}
