//! The auto-refresh loop as data (`spawn_auto_refresh` / `auto_refresh_loop`
//! of the old client, brief §6).
//!
//! The old loop was a task: sleep one `check_interval` (waking early on
//! cancel), read the session, decide, maybe refresh through the single-flight
//! path (awaiting it), repeat. Here a loop is a [`Task`] that is either
//! `Sleeping` until a deadline or `Refreshing` (its `Path::Auto(generation)`
//! waiter is queued or in flight). A tick that refreshes re-arms the sleep
//! when the refresh resolves, so the next deadline is `completion +
//! check_interval`, exactly as the task slept after awaiting the refresh.
//!
//! Cancelling (`stop`, a sign-out, a restart) drops a sleeping task at once
//! and lets a refreshing one finish: its refresh is never aborted, its result
//! still commits under the usual checks, and when it resolves the loop
//! (whose generation is gone) simply does not re-arm, like the retiring task
//! that saw its `Notify` permit and exited.

use std::time::Duration;

use super::refresh::Outcome;
use super::{deadline, should_refresh, AutoRefreshConfig, Now, Path, TokenMachine, Waiter};

/// What a running loop is doing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Phase {
    /// Waiting for the next tick.
    Sleeping {
        /// The tick's deadline.
        until: Now,
    },
    /// Its refresh is queued or in flight (`Path::Auto(generation)`).
    Refreshing,
}

/// One incarnation of the loop (`RefreshTask`).
#[derive(Debug, Clone)]
pub(crate) struct Task {
    /// Tells this incarnation's refresh outcomes from a retired one's.
    pub generation: u64,
    /// The configuration it was started with.
    pub config: AutoRefreshConfig,
    /// Consecutive transient failures.
    pub failures: u32,
    /// Ticks skipped since the last attempt once in back-off.
    pub skipped: u32,
    /// Sleeping or refreshing.
    pub phase: Phase,
}

/// The auto-refresh state (`AutoRefreshState`).
#[derive(Debug, Default)]
pub(crate) struct AutoRefresh {
    /// The configuration the user asked for; `None` once stopped explicitly.
    /// A sign-out keeps it, so the next store resumes the loop.
    config: Option<AutoRefreshConfig>,
    /// The running loop.
    task: Option<Task>,
    /// The next generation.
    next_generation: u64,
    /// The tab is hidden (`TokenMachine::visibility(false)`): no loop runs
    /// until it is visible again, as auth-js stops its ticker on hidden
    /// tabs. The configuration is kept; a store does not resume the loop
    /// while hidden.
    hidden: bool,
}

impl AutoRefresh {
    /// No configuration, no loop; `hidden` says whether the tab starts
    /// hidden (nothing spawns until `set_hidden(false)`).
    pub(crate) fn new(hidden: bool) -> Self {
        Self {
            hidden,
            ..Self::default()
        }
    }

    /// The configured margin, if any.
    pub(crate) fn margin(&self) -> Option<Duration> {
        self.config.as_ref().map(|c| c.refresh_margin)
    }

    /// `is_auto_refresh_running()`.
    pub(crate) fn is_running(&self) -> bool {
        self.task.is_some()
    }

    /// Whether the loop is paused because the tab is hidden.
    #[cfg(test)]
    pub(crate) fn is_hidden(&self) -> bool {
        self.hidden
    }

    /// Another client refreshed or signed in (auth-js clears its cached
    /// refresh failure on `TOKEN_REFRESHED` / `SIGNED_IN` from another
    /// tab): a running loop's back-off is over.
    pub(crate) fn reset_backoff(&mut self) {
        if let Some(task) = self.task.as_mut() {
            task.failures = 0;
            task.skipped = 0;
        }
    }

    /// The running loop.
    #[cfg(test)]
    pub(crate) fn task(&self) -> Option<&Task> {
        self.task.as_ref()
    }

    /// The running loop's generation.
    #[cfg(test)]
    pub(crate) fn generation(&self) -> Option<u64> {
        self.task.as_ref().map(|t| t.generation)
    }

    /// The running loop's generation, if it is refreshing.
    #[cfg(test)]
    pub(crate) fn refreshing_generation(&self) -> Option<u64> {
        self.task
            .as_ref()
            .filter(|t| t.phase == Phase::Refreshing)
            .map(|t| t.generation)
    }

    /// The sleeping loop's deadline.
    pub(crate) fn deadline(&self) -> Option<Now> {
        match self.task.as_ref().map(|t| t.phase) {
            Some(Phase::Sleeping { until }) => Some(until),
            _ => None,
        }
    }

    /// Fire the deadline if it is due: the task leaves `Sleeping`. Returns
    /// whether it fired.
    pub(crate) fn take_due(&mut self, now: Now) -> bool {
        match self.task.as_mut() {
            Some(task) => match task.phase {
                Phase::Sleeping { until } if until <= now => {
                    task.phase = Phase::Refreshing;
                    true
                }
                _ => false,
            },
            None => false,
        }
    }

    /// `spawn_auto_refresh`: a fresh loop, sleeping its first tick. Nothing
    /// is spawned while the tab is hidden (the loop starts when it is
    /// visible again).
    fn spawn(&mut self, now: Now, config: AutoRefreshConfig) {
        if self.hidden {
            return;
        }
        let generation = self.next_generation;
        self.next_generation = generation.wrapping_add(1);
        let until = deadline(now, config.check_interval);
        self.task = Some(Task {
            generation,
            config,
            failures: 0,
            skipped: 0,
            phase: Phase::Sleeping { until },
        });
    }

    /// `cancel_auto_refresh_task`: the loop stops at its next sleep. A
    /// refreshing one finishes its refresh (its outcome then finds no loop
    /// of its generation and is ignored).
    fn cancel(&mut self) {
        self.task = None;
    }

    /// The wall clock jumped back by `back`: move the sleeping deadline back
    /// with it, so the tick still fires after the remaining interval.
    pub(crate) fn rebase(&mut self, back: Duration) {
        if let Some(task) = self.task.as_mut() {
            if let Phase::Sleeping { until } = &mut task.phase {
                *until = until.saturating_sub(back);
            }
        }
    }

    #[cfg(test)]
    /// A deadline only while sleeping; a loop only with a configuration.
    pub(crate) fn check_consistency(&self) -> Result<(), String> {
        if self.task.is_some() && self.config.is_none() {
            return Err("auto-refresh loop running without a configuration".to_string());
        }
        Ok(())
    }
}

impl TokenMachine {
    /// `start_auto_refresh_with(config)`: replace any running loop (a refresh
    /// it has in flight finishes) and start one with `config`.
    pub(crate) fn start_auto_refresh(&mut self, now: Now, config: AutoRefreshConfig) {
        self.auto.cancel();
        self.auto.config = Some(config.clone());
        self.auto.spawn(now, config);
    }

    /// `stop_auto_refresh()`: no new refresh starts; one in flight finishes.
    pub(crate) fn stop_auto_refresh(&mut self) {
        self.auto.cancel();
        self.auto.config = None;
    }

    /// `cancel_auto_refresh_task`: stop the loop, keep the configuration.
    pub(crate) fn cancel_auto_refresh_task(&mut self) {
        self.auto.cancel();
    }

    /// `resume_auto_refresh`: restart the loop after a store if the user
    /// enabled it and a sign-out stopped it.
    pub(crate) fn resume_auto_refresh(&mut self, now: Now) {
        if self.auto.task.is_none() {
            if let Some(config) = self.auto.config.clone() {
                self.auto.spawn(now, config);
            }
        }
    }

    /// The tab was hidden or shown: a hidden tab runs no loop (one in
    /// flight finishes, like a cancelled one); a visible tab resumes the
    /// configured loop.
    pub(crate) fn set_hidden(&mut self, now: Now, hidden: bool) {
        self.auto.hidden = hidden;
        if hidden {
            self.auto.cancel();
        } else {
            self.resume_auto_refresh(now);
        }
    }

    /// One iteration of `auto_refresh_loop` after its sleep (the task is
    /// already `Refreshing`; it goes back to sleep unless a refresh starts).
    pub(crate) fn auto_tick(&mut self, now: Now) {
        // A grant whose client authentication failed is not retried in the
        // background: the same credentials would fail again.
        let paused = self.client_auth_failed.is_some();
        let Some(task) = self.auto.task.as_mut() else {
            return;
        };
        let backoff = task.config.max_retries.max(1);
        let tokens = if paused { None } else { self.tokens.as_ref() };
        let Some(set) = tokens else {
            task.failures = 0;
            task.phase = Phase::Sleeping {
                until: deadline(now, task.config.check_interval),
            };
            return;
        };
        if !should_refresh(set, task.config.refresh_margin, now) {
            task.failures = 0;
            task.phase = Phase::Sleeping {
                until: deadline(now, task.config.check_interval),
            };
            return;
        }
        if task.failures >= backoff && task.skipped + 1 < backoff {
            task.skipped += 1;
            task.phase = Phase::Sleeping {
                until: deadline(now, task.config.check_interval),
            };
            return;
        }
        task.skipped = 0;
        let generation = task.generation;
        let used = set.refresh_token.clone();
        self.enqueue(
            now,
            Waiter::Stored {
                used,
                path: Path::Auto(generation),
            },
        );
    }

    /// The loop's refresh resolved: update the backoff counters and sleep
    /// again, if this generation of the loop is still the running one.
    pub(crate) fn on_auto_outcome(&mut self, now: Now, generation: u64, outcome: &Outcome) {
        let Some(task) = self
            .auto
            .task
            .as_mut()
            .filter(|t| t.generation == generation && t.phase == Phase::Refreshing)
        else {
            // Retired (cancelled or replaced while refreshing): the old task
            // exits here without re-arming.
            return;
        };
        match outcome {
            Outcome::Tokens(_) | Outcome::NoSession => task.failures = 0,
            // Already cleared by the refresh (if unchanged): nothing to retry.
            Outcome::Failed { terminal: true, .. } => task.failures = 0,
            // Client authentication failed: the loop pauses (see
            // `auto_tick`) instead of backing off.
            Outcome::ClientAuth(_) => task.failures = 0,
            // Transient (network, 5xx, a failed persist): the refresh token
            // may still be valid, so keep the tokens and try again later.
            Outcome::Failed {
                terminal: false, ..
            }
            | Outcome::PersistFailed(_) => task.failures = task.failures.saturating_add(1),
        }
        task.phase = Phase::Sleeping {
            until: deadline(now, task.config.check_interval),
        };
    }
}
