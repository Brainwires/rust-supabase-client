//! Deterministic tests of the machine, driven by a fake driver with a
//! virtual clock (brief §7). No sockets, no sleeps, no tasks.

mod harness;
mod scenarios_channel;
mod scenarios_conn;
mod scenarios_route;

// The proptest dev-dependency is native-only.
#[cfg(not(target_arch = "wasm32"))]
mod proptest_channel;
#[cfg(not(target_arch = "wasm32"))]
mod proptest_conn;
#[cfg(not(target_arch = "wasm32"))]
mod proptest_route;
