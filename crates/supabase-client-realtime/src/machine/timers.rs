//! The machine's deadline set.
//!
//! Every timer the protocol needs (heartbeat, join and ack timeouts,
//! reconnect and rejoin backoff) is a deadline in one ordered set. The
//! machine arms and cancels them eagerly, so the set holds exactly the
//! deadlines of live things (brief §8, invariant 6), `poll_timeout` is its
//! minimum, and `handle_timeout(now)` fires everything due in deadline
//! order, ties broken by creation order (brief §1).

use std::collections::BTreeMap;

use super::{ChannelId, Now};

/// Handle of one armed deadline, used to cancel it or to check that a
/// fired deadline is still the one its owner holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct TimerId(u64);

/// What a deadline is for. The payload names the thing the deadline belongs
/// to, so a fired timer can be checked against the current state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TimerKind {
    /// Send the next heartbeat (or declare the connection dead if the last
    /// one was not acknowledged). At most one exists while Open.
    Heartbeat,
    /// Foreground liveness probe deadline (5 s): if the outstanding heartbeat
    /// is still unacknowledged when this fires, close the socket and reconnect
    /// immediately without backoff.
    LivenessProbe,
    /// Deferred socket disconnect deadline: when the last channel was removed
    /// and `disconnect_delay` is configured, close the socket if still idle.
    DeferredDisconnect,
    /// Reconnect backoff elapsed: open the socket again. Exactly one exists
    /// while in Backoff.
    Backoff,
    /// A `phx_join` with this ref was not answered.
    JoinTimeout {
        /// Channel the join belongs to.
        channel: ChannelId,
        /// Ref (and join_ref) of the join.
        reference: u64,
    },
    /// An acknowledged broadcast with this ref was not answered. // phase 3
    AckTimeout {
        /// Ref of the broadcast.
        reference: u64,
    },
    /// Rejoin backoff of an Errored channel elapsed.
    Rejoin {
        /// Channel to rejoin.
        channel: ChannelId,
    },
}

/// Ordered set of deadlines.
///
/// `by_deadline` orders by `(deadline, seq)`, so equal deadlines fire in
/// creation order; `by_id` finds an entry's deadline for cancellation.
#[derive(Debug, Default)]
pub(crate) struct Timers {
    by_deadline: BTreeMap<(Now, u64), TimerKind>,
    by_id: BTreeMap<u64, Now>,
    next_seq: u64,
}

impl Timers {
    /// An empty set.
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Arm a deadline at `at`. Later calls with the same `at` fire after it.
    pub(crate) fn arm(&mut self, at: Now, kind: TimerKind) -> TimerId {
        let seq = self.next_seq;
        self.next_seq = seq.wrapping_add(1);
        self.by_deadline.insert((at, seq), kind);
        self.by_id.insert(seq, at);
        TimerId(seq)
    }

    /// Cancel a deadline. Returns whether it was still armed (a deadline
    /// that already fired, or was cancelled before, is not).
    pub(crate) fn cancel(&mut self, id: TimerId) -> bool {
        match self.by_id.remove(&id.0) {
            Some(at) => self.by_deadline.remove(&(at, id.0)).is_some(),
            None => false,
        }
    }

    /// Cancel every deadline.
    pub(crate) fn clear(&mut self) {
        self.by_deadline.clear();
        self.by_id.clear();
    }

    /// The earliest armed deadline.
    pub(crate) fn next_deadline(&self) -> Option<Now> {
        self.by_deadline.keys().next().map(|(at, _)| *at)
    }

    /// Remove and return every deadline `<= now`, earliest first (ties in
    /// creation order). Deadlines armed while the caller handles them are
    /// not included, even if they are already due, so a zero-length
    /// interval cannot make one `handle_timeout` loop forever.
    pub(crate) fn take_due(&mut self, now: Now) -> Vec<(TimerId, TimerKind)> {
        // Keys are `(deadline, seq)` with `seq < u64::MAX`, so everything
        // with `deadline <= now` sorts strictly before `(now, u64::MAX)`.
        let later = self.by_deadline.split_off(&(now, u64::MAX));
        let due = std::mem::replace(&mut self.by_deadline, later);
        due.into_iter()
            .map(|((_, seq), kind)| {
                self.by_id.remove(&seq);
                (TimerId(seq), kind)
            })
            .collect()
    }

    #[cfg(test)]
    /// Whether no deadline is armed.
    pub(crate) fn is_empty(&self) -> bool {
        self.by_deadline.is_empty()
    }

    #[cfg(test)]
    /// Number of armed deadlines.
    pub(crate) fn len(&self) -> usize {
        self.by_deadline.len()
    }

    #[cfg(test)]
    /// The deadline of an armed timer, if it is still armed.
    pub(crate) fn deadline_of(&self, id: TimerId) -> Option<Now> {
        self.by_id.get(&id.0).copied()
    }

    #[cfg(test)]
    /// The kind of an armed timer, if it is still armed.
    pub(crate) fn kind_of(&self, id: TimerId) -> Option<&TimerKind> {
        let at = self.by_id.get(&id.0)?;
        self.by_deadline.get(&(*at, id.0))
    }

    #[cfg(test)]
    /// Every armed deadline in firing order.
    pub(crate) fn iter(&self) -> impl Iterator<Item = (TimerId, Now, &TimerKind)> {
        self.by_deadline
            .iter()
            .map(|((at, seq), kind)| (TimerId(*seq), *at, kind))
    }

    #[cfg(test)]
    /// Internal consistency: both indexes describe the same set.
    pub(crate) fn check_consistency(&self) -> Result<(), String> {
        if self.by_deadline.len() != self.by_id.len() {
            return Err(format!(
                "timer indexes disagree: {} by deadline, {} by id",
                self.by_deadline.len(),
                self.by_id.len()
            ));
        }
        for (at, seq) in self.by_deadline.keys() {
            if self.by_id.get(seq) != Some(at) {
                return Err(format!("timer {seq} at {at:?} missing from the id index"));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    const fn ms(n: u64) -> Now {
        Duration::from_millis(n)
    }

    fn kinds(due: &[(TimerId, TimerKind)]) -> Vec<&TimerKind> {
        due.iter().map(|(_, k)| k).collect()
    }

    #[test]
    fn fires_in_deadline_order_with_ties_in_creation_order() {
        let mut t = Timers::new();
        let a = t.arm(ms(20), TimerKind::Backoff);
        let b = t.arm(ms(10), TimerKind::Heartbeat);
        let c = t.arm(
            ms(10),
            TimerKind::Rejoin {
                channel: ChannelId(1),
            },
        );
        let d = t.arm(ms(30), TimerKind::AckTimeout { reference: 7 });
        assert_eq!(t.next_deadline(), Some(ms(10)));
        assert_eq!(t.len(), 4);

        let due = t.take_due(ms(20));
        assert_eq!(
            due.iter().map(|(id, _)| *id).collect::<Vec<_>>(),
            vec![b, c, a]
        );
        assert_eq!(
            kinds(&due),
            vec![
                &TimerKind::Heartbeat,
                &TimerKind::Rejoin {
                    channel: ChannelId(1)
                },
                &TimerKind::Backoff
            ]
        );
        assert_eq!(t.len(), 1);
        assert_eq!(t.next_deadline(), Some(ms(30)));
        assert_eq!(t.kind_of(d), Some(&TimerKind::AckTimeout { reference: 7 }));
        assert_eq!(t.deadline_of(b), None, "fired timers are gone");
        t.check_consistency().unwrap();
    }

    #[test]
    fn take_due_is_inclusive_and_leaves_later_ones() {
        let mut t = Timers::new();
        t.arm(ms(5), TimerKind::Heartbeat);
        t.arm(ms(6), TimerKind::Backoff);
        assert!(t.take_due(ms(4)).is_empty());
        assert_eq!(kinds(&t.take_due(ms(5))), vec![&TimerKind::Heartbeat]);
        assert_eq!(t.next_deadline(), Some(ms(6)));
        assert_eq!(kinds(&t.take_due(ms(100))), vec![&TimerKind::Backoff]);
        assert!(t.is_empty());
        assert_eq!(t.next_deadline(), None);
        t.check_consistency().unwrap();
    }

    #[test]
    fn cancel_and_clear() {
        let mut t = Timers::new();
        let a = t.arm(ms(1), TimerKind::Heartbeat);
        let b = t.arm(ms(1), TimerKind::Backoff);
        assert!(t.cancel(a));
        assert!(!t.cancel(a), "cancel is idempotent");
        assert_eq!(t.deadline_of(a), None);
        assert_eq!(t.deadline_of(b), Some(ms(1)));
        assert_eq!(kinds(&t.take_due(ms(1))), vec![&TimerKind::Backoff]);
        assert!(!t.cancel(b), "a fired timer cannot be cancelled");

        t.arm(ms(2), TimerKind::Heartbeat);
        t.arm(ms(3), TimerKind::Heartbeat);
        t.clear();
        assert!(t.is_empty());
        assert_eq!(t.next_deadline(), None);
        t.check_consistency().unwrap();
    }

    #[test]
    fn iter_is_in_firing_order() {
        let mut t = Timers::new();
        let a = t.arm(ms(9), TimerKind::Heartbeat);
        let b = t.arm(ms(3), TimerKind::Backoff);
        let order: Vec<_> = t.iter().map(|(id, at, _)| (id, at)).collect();
        assert_eq!(order, vec![(b, ms(3)), (a, ms(9))]);
    }

    #[test]
    fn same_deadline_many_times_keeps_every_entry() {
        let mut t = Timers::new();
        for _ in 0..5 {
            t.arm(ms(1), TimerKind::Heartbeat);
        }
        assert_eq!(t.len(), 5);
        assert_eq!(t.take_due(ms(1)).len(), 5);
        t.check_consistency().unwrap();
    }
}
