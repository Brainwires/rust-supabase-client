//! Deterministic tests of the token machine, driven by a fake driver with a
//! virtual wall clock. No sockets, no sleeps, no tasks.

mod harness;
mod scenarios_grant;
mod scenarios_session;
mod scenarios_sync;

// The proptest dev-dependency is native-only.
#[cfg(not(target_arch = "wasm32"))]
mod lean_oracle;
#[cfg(not(target_arch = "wasm32"))]
mod proptest_machine;

/// The machine proptest's configuration: `default_cases` cases (sized so
/// they stay within a few seconds locally), unless `PROPTEST_CASES` is set,
/// which CI uses to run many more.
#[cfg(not(target_arch = "wasm32"))]
fn proptest_config(default_cases: u32) -> proptest::test_runner::Config {
    let mut config = proptest::test_runner::Config::default();
    if std::env::var_os("PROPTEST_CASES").is_none() {
        config.cases = default_cases;
    }
    config
}
