//! Deterministic tests of the machine, driven by a fake driver with a
//! virtual clock (brief §7). No sockets, no sleeps, no tasks.

mod harness;
mod scenarios_channel;
mod scenarios_conn;
mod scenarios_route;

// The proptest dev-dependency is native-only.
#[cfg(not(target_arch = "wasm32"))]
mod lean_oracle;
#[cfg(not(target_arch = "wasm32"))]
mod proptest_channel;
#[cfg(not(target_arch = "wasm32"))]
mod proptest_conn;
#[cfg(not(target_arch = "wasm32"))]
mod proptest_machine;
#[cfg(not(target_arch = "wasm32"))]
mod proptest_route;

/// The machine proptests' configuration: `default_cases` cases (sized so
/// all of them together stay within a few seconds locally), unless
/// `PROPTEST_CASES` is set, which CI uses to run many more.
#[cfg(not(target_arch = "wasm32"))]
fn proptest_config(default_cases: u32) -> proptest::test_runner::Config {
    let mut config = proptest::test_runner::Config::default();
    if std::env::var_os("PROPTEST_CASES").is_none() {
        config.cases = default_cases;
    }
    config
}
