//! The I/O driver of the [`TokenMachine`]: what runs the session subsystem
//! of an `AuthClient`, and a `ManagedOAuthGrant`, on the pure machine.
//!
//! The machine lives in a `std::sync::Mutex` ([`TokenDriver`]) that every
//! handle of the client shares. A caller's operation (`get_session`,
//! `sign_out`, `start_auto_refresh`, ...) is stepped **synchronously** by the
//! caller: it locks the machine, feeds its command stamped with the wall
//! clock, moves the outputs the step produced onto the driver's queue and
//! unlocks, so the in-memory state changes at once (the sync getters, and a
//! `start_auto_refresh()` followed by `is_auto_refresh_running()`, see it)
//! and the single-flight and waiter semantics are exactly the machine's: no
//! lock is held across any `.await`, and no second lock decides anything.
//!
//! The queued outputs are executed, in order, by **one task per client**
//! (started lazily by the first operation, so constructing a client needs no
//! runtime): `Persist` and `RemoveCodeVerifier` are awaited inline, so
//! storage sees commits in commit order and an `Emit` / `Complete` follows
//! the storage write it reports, exactly as the old write lock ordered
//! them; `Refresh` and `LoadStored` become in-flight futures the task polls
//! alongside its queue, so a slow server or store never blocks the other
//! operations (a sign-out during a refresh is handled by the machine, as
//! before); `Emit` broadcasts; `Complete` resolves the caller's oneshot.
//! The task also sleeps until the machine's auto-refresh deadline and feeds
//! `handle_timeout`. The results of the I/O it ran (`refresh_done`,
//! `storage_loaded`, `persisted`) are fed back the same way, stamped with
//! the wall clock when they arrived.
//!
//! The task holds the client weakly: when the last handle is dropped the
//! wake channel closes and the task exits; the client's `Drop` also aborts
//! it, so an in-flight refresh is never written anywhere after that.
//!
//! What the I/O *is* (the refresh endpoint, the store, the event channel,
//! the token slot) is the [`TokenIo`] implementation of the client, so the
//! same driver serves sessions and grants.

/// `setTimeout` with `unref` (Node / Deno): the driver's sleep on wasm32.
#[cfg(target_arch = "wasm32")]
mod unref_sleep;

use std::collections::{HashMap, VecDeque};
use std::future::{pending, poll_fn, Future};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::task::Poll;
use std::time::Duration;

use supabase_client_core::platform::{self, SpawnHandle};
use tokio::sync::{mpsc, oneshot};
use tracing::{debug, warn};

use crate::error::AuthError;
use crate::store::MaybeSendSync;
use crate::token_machine::{
    classify_refresh_error, AttemptId, Change, Command, MachineConfig, Now, OpId, OpOk, Output,
    PersistId, TokenMachine, TokenSet,
};

/// A boxed I/O future (`Send` on native targets, not on wasm32, like
/// [`crate::StoreFuture`]).
#[cfg(not(target_arch = "wasm32"))]
pub(crate) type IoFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;
/// A boxed I/O future (`Send` on native targets, not on wasm32, like
/// [`crate::StoreFuture`]).
#[cfg(target_arch = "wasm32")]
pub(crate) type IoFuture<T> = Pin<Box<dyn Future<Output = T>>>;

/// The wall clock, as the machine wants it: time since the UNIX epoch. Uses
/// `time` (which works on wasm32 through its `wasm-bindgen` feature;
/// `SystemTime::now()` panics there). Whole seconds agree with
/// `OffsetDateTime::unix_timestamp()`, the old `now_secs()`.
pub(crate) fn now() -> Now {
    let nanos = time::OffsetDateTime::now_utc().unix_timestamp_nanos();
    let nanos = u128::try_from(nanos).unwrap_or(0);
    let secs = u64::try_from(nanos / 1_000_000_000).unwrap_or(u64::MAX);
    let sub = (nanos % 1_000_000_000) as u32;
    Duration::new(secs, sub)
}

/// The longest one sleep of the task lasts: JS timers take 32-bit
/// milliseconds, and a spurious wake-up is harmless (the machine fires
/// nothing that is not due).
const MAX_SLEEP: Duration = Duration::from_secs(3600);

/// The task's sleep: tokio on native; on wasm32 a `setTimeout` that is
/// unref'd in Node / Deno so the auto-refresh timer never keeps a process
/// alive by itself (auth-js parity, see `unref_sleep`).
#[cfg(not(target_arch = "wasm32"))]
async fn sleep(duration: Duration) {
    platform::sleep(duration).await;
}

/// See the native `sleep`.
#[cfg(target_arch = "wasm32")]
async fn sleep(duration: Duration) {
    unref_sleep::sleep(duration).await;
}

// ── The I/O a token holder provides ───────────────────────────────────────────

/// The I/O behind a [`TokenMachine`]: how its holder refreshes, loads,
/// persists and notifies. `AuthClientInner` implements it for sessions
/// (GoTrue `/token`, the `SessionStore`, the broadcast channel, the token
/// slot); `ManagedOAuthGrant` for grants (`/oauth/token`, its persister).
///
/// Every method is called by the driver task with no lock held; the futures
/// returned must be `'static` (they are polled after the call returns).
pub(crate) trait TokenIo: MaybeSendSync + 'static {
    /// The machine and its queue.
    fn driver(&self) -> &TokenDriver;

    /// `Output::Refresh`: spend `refresh_token` for a new token set.
    fn refresh(&self, refresh_token: String) -> IoFuture<Result<TokenSet, AuthError>>;

    /// `Output::LoadStored`: the persisted tokens, if any.
    fn load_stored(&self) -> IoFuture<Result<Option<String>, AuthError>>;

    /// `Output::Persist`: write `value`, or remove the stored value for
    /// `None`. The implementation logs a failure; the result is also fed
    /// back to the machine (`persisted`).
    fn persist(&self, value: Option<String>) -> IoFuture<Result<(), AuthError>>;

    /// `Output::RemoveCodeVerifier` (sessions).
    fn remove_code_verifier(&self) -> IoFuture<()>;

    /// `Output::SyncTokenSink` (sessions).
    fn sync_token_sink(&self, token: Option<String>);

    /// `Output::Emit`: tell the subscribers.
    fn emit(&self, change: Change);
}

// ── The shared machine ────────────────────────────────────────────────────────

/// A caller's pending result.
type Waiter = oneshot::Sender<Result<OpOk, AuthError>>;

/// The driver task, from the handles' side.
enum Task {
    /// Not started: the wake receiver waits for the first operation.
    NotStarted(mpsc::UnboundedReceiver<()>),
    /// Running.
    Running(SpawnHandle),
    /// Aborted by the client's `Drop`.
    Stopped,
}

/// What the std mutex guards.
struct Core {
    machine: TokenMachine,
    /// Callers waiting for a `Complete`.
    ops: HashMap<OpId, Waiter>,
    /// Outputs the machine produced and the task has not executed yet, in
    /// causal order.
    pending: VecDeque<Output>,
    next_op: u64,
    task: Task,
}

impl Core {
    /// A fresh operation id.
    fn alloc_op(&mut self) -> OpId {
        let op = OpId(self.next_op);
        self.next_op = self.next_op.wrapping_add(1);
        op
    }

    /// Move the machine's outputs onto the queue.
    fn drain(&mut self) {
        while let Some(output) = self.machine.poll_output() {
            self.pending.push_back(output);
        }
    }

    /// Take the whole queue, resolving the waiters of its `Complete`s.
    fn take_batch(&mut self) -> Vec<Job> {
        let Core { pending, ops, .. } = self;
        pending
            .drain(..)
            .map(|output| match output {
                Output::Refresh {
                    attempt,
                    refresh_token,
                } => Job::Refresh {
                    attempt,
                    refresh_token,
                },
                Output::LoadStored => Job::Load,
                Output::Persist { id, value } => Job::Persist { id, value },
                Output::RemoveCodeVerifier => Job::RemoveCodeVerifier,
                Output::SyncTokenSink(token) => Job::SyncTokenSink(token),
                Output::Emit(change) => Job::Emit(change),
                Output::Complete { op, result } => Job::Complete(ops.remove(&op), result),
            })
            .collect()
    }

    /// Start the task if it never ran. Needs a runtime (callers are async,
    /// or documented to run inside one).
    fn ensure_task<Io: TokenIo>(&mut self, io: &Arc<Io>) {
        if matches!(self.task, Task::NotStarted(_)) {
            let Task::NotStarted(wake) = std::mem::replace(&mut self.task, Task::Stopped) else {
                return;
            };
            self.task = Task::Running(platform::spawn(run(Arc::downgrade(io), wake)));
        }
    }
}

/// The token machine of one client, shared by all its handles and its
/// driver task. See the module documentation.
pub(crate) struct TokenDriver {
    core: Mutex<Core>,
    /// Wakes the task after a step queued outputs (or changed the deadline).
    wake: mpsc::UnboundedSender<()>,
}

impl TokenDriver {
    /// A machine with `config`, nothing stored, task not started.
    pub(crate) fn new(config: &MachineConfig) -> Self {
        let (wake, wake_rx) = mpsc::unbounded_channel();
        Self {
            core: Mutex::new(Core {
                machine: TokenMachine::new(config),
                ops: HashMap::new(),
                pending: VecDeque::new(),
                next_op: 1,
                task: Task::NotStarted(wake_rx),
            }),
            wake,
        }
    }

    fn lock(&self) -> MutexGuard<'_, Core> {
        self.core
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Read the machine's state synchronously (the sync getters).
    pub(crate) fn with_machine<R>(&self, f: impl FnOnce(&TokenMachine) -> R) -> R {
        f(&self.lock().machine)
    }

    /// Change the machine's state outside a command (the unit tests' spent
    /// history setup). Outputs it produces, if any, wait for the next step.
    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(crate) fn with_machine_mut<R>(&self, f: impl FnOnce(&mut TokenMachine) -> R) -> R {
        f(&mut self.lock().machine)
    }

    /// Install the initial tokens of a new machine (see
    /// `TokenMachine::seed`). Needs no runtime: nothing is queued.
    pub(crate) fn seed(&self, set: TokenSet) {
        self.lock().machine.seed(now(), set);
    }

    /// Stop the task (the client's `Drop`): nothing it had in flight is
    /// observed any more.
    pub(crate) fn abort(&self) {
        let task = std::mem::replace(&mut self.lock().task, Task::Stopped);
        #[allow(unused_mut)]
        if let Task::Running(mut handle) = task {
            handle.abort();
        }
    }

    /// Step the machine with the command `make(op)` at the wall clock `now`,
    /// queue its outputs and wake the task. Returns the receiver of the
    /// operation's result if `wait`.
    fn step<Io: TokenIo>(
        io: &Arc<Io>,
        make: impl FnOnce(OpId) -> Command,
        wait: bool,
    ) -> Option<oneshot::Receiver<Result<OpOk, AuthError>>> {
        let driver = io.driver();
        let rx = {
            let mut core = driver.lock();
            let op = core.alloc_op();
            let rx = wait.then(|| {
                let (tx, rx) = oneshot::channel();
                core.ops.insert(op, tx);
                rx
            });
            let cmd = make(op);
            debug_assert_eq!(cmd.op(), op, "the command must carry the allocated op");
            core.machine.handle_command(now(), cmd);
            core.drain();
            core.ensure_task(io);
            rx
        };
        // Closed only once the task is gone (the client is being dropped).
        let _ = driver.wake.send(());
        rx
    }
}

/// Run the command `make(op)` on `io`'s machine and wait for its result.
pub(crate) async fn request<Io: TokenIo>(
    io: &Arc<Io>,
    make: impl FnOnce(OpId) -> Command,
) -> Result<OpOk, AuthError> {
    let rx = TokenDriver::step(io, make, true).expect("a receiver when waiting");
    // The task drops a waiter only when it is aborted, which the client's
    // `Drop` does: no caller can be waiting then. Kept as an error anyway.
    rx.await.unwrap_or_else(|_| Err(driver_stopped()))
}

/// Run the command `make(op)` on `io`'s machine without waiting for its
/// result (the synchronous `start_auto_refresh` / `stop_auto_refresh`): the
/// state changes before this returns, the task runs the outputs.
pub(crate) fn step_detached<Io: TokenIo>(io: &Arc<Io>, make: impl FnOnce(OpId) -> Command) {
    TokenDriver::step(io, make, false);
}

/// Feed an input that is not a command (`external_change`, `visibility`:
/// what the cross-tab component reports) stamped with the wall clock, queue
/// its outputs and wake the task. Like a detached step, the state changes
/// before this returns.
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
pub(crate) fn input<Io: TokenIo>(io: &Arc<Io>, feed: impl FnOnce(&mut TokenMachine, Now)) {
    let driver = io.driver();
    {
        let mut core = driver.lock();
        feed(&mut core.machine, now());
        core.drain();
        core.ensure_task(io);
    }
    let _ = driver.wake.send(());
}

/// The error of an operation whose driver task is gone.
fn driver_stopped() -> AuthError {
    AuthError::InvalidConfig("the auth client's session driver has stopped".to_string())
}

// ── The task ──────────────────────────────────────────────────────────────────

/// One queued output, with its `Complete` waiter resolved.
enum Job {
    Refresh {
        attempt: AttemptId,
        refresh_token: String,
    },
    Load,
    Persist {
        id: PersistId,
        value: Option<String>,
    },
    RemoveCodeVerifier,
    SyncTokenSink(Option<String>),
    Emit(Change),
    Complete(Option<Waiter>, Result<OpOk, AuthError>),
}

/// What woke the task.
enum Event {
    /// A step queued outputs or changed the deadline.
    Wake,
    /// Every `TokenDriver` (so every client handle) is gone.
    Closed,
    /// The in-flight refresh finished.
    RefreshDone(AttemptId, Result<TokenSet, AuthError>),
    /// The in-flight storage load finished.
    Loaded(Result<Option<String>, AuthError>),
    /// The auto-refresh deadline passed.
    Timeout,
}

/// The task's own state: what is in flight and the deadline it sleeps on.
struct Runner<Io: TokenIo> {
    io: Weak<Io>,
    wake: mpsc::UnboundedReceiver<()>,
    refresh: Option<IoFuture<(AttemptId, Result<TokenSet, AuthError>)>>,
    load: Option<IoFuture<Result<Option<String>, AuthError>>>,
    deadline: Option<Now>,
}

/// The task body: runs until the client is gone.
async fn run<Io: TokenIo>(io: Weak<Io>, wake: mpsc::UnboundedReceiver<()>) {
    let mut runner = Runner {
        io,
        wake,
        refresh: None,
        load: None,
        deadline: None,
    };
    loop {
        let event = runner.next_event().await;
        let Some(io) = runner.io.upgrade() else {
            return;
        };
        match event {
            Event::Closed => return,
            Event::Wake => {}
            Event::RefreshDone(attempt, result) => {
                runner.refresh = None;
                runner.feed(&io, |m, now| {
                    let result = result.map_err(|err| classify_refresh_error(m.kind(), err));
                    m.refresh_done(now, attempt, result);
                });
            }
            Event::Loaded(result) => {
                runner.load = None;
                runner.feed(&io, |m, now| m.storage_loaded(now, result));
            }
            Event::Timeout => runner.feed(&io, |m, now| m.handle_timeout(now)),
        }
        runner.execute_all(&io).await;
    }
}

impl<Io: TokenIo> Runner<Io> {
    /// Wait for the next event: a wake, the refresh or load in flight, or
    /// the deadline, in that order of preference.
    async fn next_event(&mut self) -> Event {
        let wait = self
            .deadline
            .map(|at| at.saturating_sub(now()).min(MAX_SLEEP));
        let sleep = async {
            match wait {
                Some(d) => sleep(d).await,
                None => pending().await,
            }
        };
        let mut sleep = std::pin::pin!(sleep);
        let Self {
            wake,
            refresh,
            load,
            ..
        } = self;
        poll_fn(|cx| {
            match wake.poll_recv(cx) {
                Poll::Ready(Some(())) => return Poll::Ready(Event::Wake),
                Poll::Ready(None) => return Poll::Ready(Event::Closed),
                Poll::Pending => {}
            }
            if let Some(fut) = refresh.as_mut() {
                if let Poll::Ready((attempt, result)) = fut.as_mut().poll(cx) {
                    return Poll::Ready(Event::RefreshDone(attempt, result));
                }
            }
            if let Some(fut) = load.as_mut() {
                if let Poll::Ready(result) = fut.as_mut().poll(cx) {
                    return Poll::Ready(Event::Loaded(result));
                }
            }
            if sleep.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Event::Timeout);
            }
            Poll::Pending
        })
        .await
    }

    /// Feed one input stamped with the wall clock and queue its outputs.
    fn feed(&mut self, io: &Arc<Io>, input: impl FnOnce(&mut TokenMachine, Now)) {
        let mut core = io.driver().lock();
        input(&mut core.machine, now());
        core.drain();
    }

    /// Execute everything queued, in order, until the queue is empty (the
    /// jobs themselves may queue more: a `Persist`'s result does), then
    /// note the deadline to sleep on.
    async fn execute_all(&mut self, io: &Arc<Io>) {
        loop {
            // Coalesce the wakes that arrived meanwhile: this pass takes
            // everything they announced.
            while let Ok(()) = self.wake.try_recv() {}
            let (batch, deadline) = {
                let mut core = io.driver().lock();
                (core.take_batch(), core.machine.poll_timeout())
            };
            self.deadline = deadline;
            if batch.is_empty() {
                return;
            }
            for job in batch {
                self.execute(io, job).await;
            }
        }
    }

    async fn execute(&mut self, io: &Arc<Io>, job: Job) {
        match job {
            Job::Refresh {
                attempt,
                refresh_token,
            } => {
                if self.refresh.is_some() {
                    // The machine never asks for two; keep the newer one.
                    warn!("a second refresh request while one is in flight; the first is dropped");
                }
                let fut = io.refresh(refresh_token);
                self.refresh = Some(Box::pin(async move { (attempt, fut.await) }));
            }
            Job::Load => {
                if self.load.is_some() {
                    warn!("a second storage load while one is in flight; the first is dropped");
                }
                self.load = Some(io.load_stored());
            }
            Job::Persist { id, value } => {
                let result = io.persist(value).await;
                self.feed(io, |m, now| m.persisted(now, id, result));
            }
            Job::RemoveCodeVerifier => io.remove_code_verifier().await,
            Job::SyncTokenSink(token) => io.sync_token_sink(token),
            Job::Emit(change) => io.emit(change),
            Job::Complete(waiter, result) => match waiter {
                // The caller may have gone (a cancelled future): fine.
                Some(tx) => {
                    let _ = tx.send(result);
                }
                // A detached step (`start_auto_refresh` and friends).
                None => debug!(ok = result.is_ok(), "completion of a detached operation"),
            },
        }
    }
}
