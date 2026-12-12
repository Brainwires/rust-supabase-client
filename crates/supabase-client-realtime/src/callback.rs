use std::sync::Arc;

use serde_json::Value;

use crate::error::RealtimeError;
use crate::machine::{BindingSpec, DispatchEvent};
use crate::types::{
    PostgresChangePayload, PostgresChangesEvent, PresenceMeta, PresenceState, SubscriptionStatus,
};

// ── Callback type aliases ─────────────────────────────────────────────────────

/// Handler invoked for each matching `postgres_changes` event.
pub type PostgresChangesCallback = Arc<dyn Fn(PostgresChangePayload) + Send + Sync + 'static>;

/// Handler invoked with the payload of a received broadcast message.
pub type BroadcastCallback = Arc<dyn Fn(Value) + Send + Sync + 'static>;

/// Handler invoked with the full presence state after a `sync`.
pub type PresenceSyncCallback = Arc<dyn Fn(&PresenceState) + Send + Sync + 'static>;

/// Handler invoked with the presence key and new metas when a client joins.
pub type PresenceJoinCallback = Arc<dyn Fn(String, Vec<PresenceMeta>) + Send + Sync + 'static>;

/// Handler invoked with the presence key and departed metas when a client leaves.
pub type PresenceLeaveCallback = Arc<dyn Fn(String, Vec<PresenceMeta>) + Send + Sync + 'static>;

/// Handler invoked with the subscription status and, on failure, the error.
pub type StatusCallback =
    Arc<dyn Fn(SubscriptionStatus, Option<RealtimeError>) + Send + Sync + 'static>;

/// Callback for `system` messages; receives the raw message payload.
pub type SystemCallback = Arc<dyn Fn(Value) + Send + Sync + 'static>;

// ── Binding ───────────────────────────────────────────────────────────────────

/// A registered event binding for a channel: what the machine needs for
/// routing ([`Binding::spec`]) plus the user callback the driver runs for
/// every [`DispatchEvent`] the machine routes to it.
pub(crate) enum Binding {
    PostgresChanges {
        /// Index into the join payload's postgres_changes array.
        filter_index: usize,
        /// Which event type this binding listens for.
        event: PostgresChangesEvent,
        callback: PostgresChangesCallback,
    },
    Broadcast {
        /// Event name, or `"*"` for every broadcast event.
        event: String,
        callback: BroadcastCallback,
    },
    PresenceSync(PresenceSyncCallback),
    PresenceJoin(PresenceJoinCallback),
    PresenceLeave(PresenceLeaveCallback),
    System(SystemCallback),
}

impl Binding {
    pub(crate) fn is_presence(&self) -> bool {
        matches!(
            self,
            Binding::PresenceSync(_) | Binding::PresenceJoin(_) | Binding::PresenceLeave(_)
        )
    }

    /// The callback-free routing description the machine works with.
    pub(crate) fn spec(&self) -> BindingSpec {
        match self {
            Binding::PostgresChanges {
                filter_index,
                event,
                ..
            } => BindingSpec::PostgresChanges {
                filter_index: *filter_index,
                event: *event,
            },
            Binding::Broadcast { event, .. } => BindingSpec::Broadcast {
                event: event.clone(),
            },
            Binding::PresenceSync(_) => BindingSpec::PresenceSync,
            Binding::PresenceJoin(_) => BindingSpec::PresenceJoin,
            Binding::PresenceLeave(_) => BindingSpec::PresenceLeave,
            Binding::System(_) => BindingSpec::System,
        }
    }

    /// Name of the binding kind, for logs.
    pub(crate) fn kind(&self) -> &'static str {
        match self {
            Binding::PostgresChanges { .. } => "postgres_changes",
            Binding::Broadcast { .. } => "broadcast",
            Binding::PresenceSync(_) => "presence_sync",
            Binding::PresenceJoin(_) => "presence_join",
            Binding::PresenceLeave(_) => "presence_leave",
            Binding::System(_) => "system",
        }
    }

    /// Run the callback with `event`. `Err` when the event is not of this
    /// binding's kind (the machine routed it wrongly).
    pub(crate) fn call(&self, event: DispatchEvent) -> Result<(), DispatchEvent> {
        match (self, event) {
            (Binding::PostgresChanges { callback, .. }, DispatchEvent::PostgresChange(p)) => {
                callback(p)
            }
            (Binding::Broadcast { callback, .. }, DispatchEvent::Broadcast(v)) => callback(v),
            (Binding::PresenceSync(callback), DispatchEvent::PresenceSync(state)) => {
                callback(&state)
            }
            (Binding::PresenceJoin(callback), DispatchEvent::PresenceJoin(key, metas)) => {
                callback(key, metas)
            }
            (Binding::PresenceLeave(callback), DispatchEvent::PresenceLeave(key, metas)) => {
                callback(key, metas)
            }
            (Binding::System(callback), DispatchEvent::System(v)) => callback(v),
            (_, event) => return Err(event),
        }
        Ok(())
    }
}
