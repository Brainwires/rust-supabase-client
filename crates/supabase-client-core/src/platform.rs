//! Platform abstractions for cross-platform async operations.
//!
//! Provides unified APIs for spawning tasks, sleeping, and timeouts
//! that work on both native (tokio) and WASM (wasm-bindgen-futures + gloo) targets.

use std::future::Future;
use std::time::Duration;

// ── Spawn ────────────────────────────────────────────────────────────────────

/// Spawn a future as a background task.
///
/// - **Native:** Uses `tokio::spawn` (requires `Send + 'static`).
/// - **WASM:** Uses `wasm_bindgen_futures::spawn_local` (no `Send` required).
#[cfg(not(target_arch = "wasm32"))]
pub fn spawn<F>(future: F) -> SpawnHandle
where
    F: Future<Output = ()> + Send + 'static,
{
    SpawnHandle {
        handle: tokio::spawn(future),
    }
}

/// Spawn a future on the current thread (`wasm_bindgen_futures::spawn_local`).
///
/// Dropping the returned [`SpawnHandle`] detaches the task (matching native
/// `tokio::spawn`); call [`SpawnHandle::abort`] to cancel it.
#[cfg(target_arch = "wasm32")]
pub fn spawn<F>(future: F) -> SpawnHandle
where
    F: Future<Output = ()> + 'static,
{
    let (abort_tx, abort_rx) = tokio::sync::oneshot::channel::<()>();
    wasm_bindgen_futures::spawn_local(async move {
        let cancel = async move {
            // Only cancel on an explicit `abort()` send; if `SpawnHandle` is
            // dropped (`Err(RecvError)`), detach so the task keeps running,
            // matching native `tokio::task::JoinHandle` drop semantics.
            if abort_rx.await.is_err() {
                std::future::pending::<()>().await;
            }
        };
        futures_util::pin_mut!(future, cancel);
        futures_util::future::select(future, cancel).await;
    });
    SpawnHandle {
        abort_tx: std::cell::Cell::new(Some(abort_tx)),
    }
}

// ── SpawnHandle ──────────────────────────────────────────────────────────────

/// Handle to a spawned background task, allowing cancellation.
#[cfg(not(target_arch = "wasm32"))]
pub struct SpawnHandle {
    handle: tokio::task::JoinHandle<()>,
}

#[cfg(not(target_arch = "wasm32"))]
impl SpawnHandle {
    /// Abort the spawned task.
    pub fn abort(&self) {
        self.handle.abort();
    }
}

/// Handle to a spawned background task, allowing cancellation.
#[cfg(target_arch = "wasm32")]
pub struct SpawnHandle {
    abort_tx: std::cell::Cell<Option<tokio::sync::oneshot::Sender<()>>>,
}

#[cfg(target_arch = "wasm32")]
impl SpawnHandle {
    /// Abort the spawned task.
    pub fn abort(&self) {
        if let Some(tx) = self.abort_tx.take() {
            let _ = tx.send(());
        }
    }
}

// ── Sleep ────────────────────────────────────────────────────────────────────

/// Sleep for the given duration.
///
/// - **Native:** Uses `tokio::time::sleep`.
/// - **WASM:** Uses `gloo_timers::future::sleep`.
#[cfg(not(target_arch = "wasm32"))]
pub async fn sleep(duration: Duration) {
    tokio::time::sleep(duration).await;
}

/// Sleep for the given duration (`gloo_timers::future::sleep`).
#[cfg(target_arch = "wasm32")]
pub async fn sleep(duration: Duration) {
    gloo_timers::future::sleep(duration).await;
}

// ── Timeout ──────────────────────────────────────────────────────────────────

/// Error returned when a timeout expires.
#[derive(Debug, Clone)]
pub struct TimeoutError;

impl std::fmt::Display for TimeoutError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "operation timed out")
    }
}

impl std::error::Error for TimeoutError {}

/// Run a future with a timeout.
///
/// - **Native:** Uses `tokio::time::timeout`.
/// - **WASM:** Races the future against `gloo_timers::future::sleep`.
#[cfg(not(target_arch = "wasm32"))]
pub async fn timeout<F, T>(duration: Duration, future: F) -> Result<T, TimeoutError>
where
    F: Future<Output = T>,
{
    tokio::time::timeout(duration, future)
        .await
        .map_err(|_| TimeoutError)
}

/// Run a future with a timeout (raced against `gloo_timers::future::sleep`).
#[cfg(target_arch = "wasm32")]
pub async fn timeout<F, T>(duration: Duration, future: F) -> Result<T, TimeoutError>
where
    F: Future<Output = T>,
{
    use futures_util::future::{select, Either};

    futures_util::pin_mut!(future);
    let sleep = gloo_timers::future::sleep(duration);
    futures_util::pin_mut!(sleep);

    match select(future, sleep).await {
        Either::Left((output, _)) => Ok(output),
        Either::Right((_, _)) => Err(TimeoutError),
    }
}

// ── Wall clock ───────────────────────────────────────────────────────────────

/// Current UTC Unix timestamp in whole seconds.
///
/// - **Native:** Uses `std::time::SystemTime::now()`.
/// - **WASM:** Uses `js_sys::Date::now()`.
#[cfg(not(target_arch = "wasm32"))]
pub fn now_unix_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Current UTC Unix timestamp in whole seconds (`Date.now() / 1000`).
#[cfg(target_arch = "wasm32")]
pub fn now_unix_secs() -> i64 {
    (js_sys::Date::now() / 1000.0) as i64
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    #[test]
    fn timeout_error_display() {
        assert_eq!(TimeoutError.to_string(), "operation timed out");
    }

    #[tokio::test]
    async fn spawn_runs_and_detaches_on_drop() {
        let done = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&done);
        let (tx, rx) = tokio::sync::oneshot::channel();
        let handle = spawn(async move {
            sleep(Duration::from_millis(15)).await;
            flag.store(true, Ordering::SeqCst);
            let _ = tx.send(());
        });
        drop(handle);
        timeout(Duration::from_secs(5), rx)
            .await
            .expect("detached task did not complete in time")
            .expect("detached task was dropped before finishing");
        assert!(done.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn spawn_abort_cancels_task() {
        let done = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&done);
        let handle = spawn(async move {
            sleep(Duration::from_secs(60)).await;
            flag.store(true, Ordering::SeqCst);
        });
        handle.abort();
        sleep(Duration::from_millis(20)).await;
        assert!(!done.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn timeout_ok_and_err() {
        let ok = timeout(Duration::from_secs(1), async { 42 }).await;
        assert_eq!(ok.unwrap(), 42);

        let err = timeout(Duration::from_millis(15), async {
            sleep(Duration::from_secs(60)).await;
            1
        })
        .await;
        assert!(err.is_err());
    }
}
