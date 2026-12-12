use std::sync::Arc;

use serde_json::Value;
use tokio::sync::RwLock;

use crate::error::RealtimeError;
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

/// A registered event binding for a channel.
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
}

// ── Callback Registry ─────────────────────────────────────────────────────────

/// Manages all event bindings for a channel.
pub(crate) struct CallbackRegistry {
    pub bindings: Arc<RwLock<Vec<Binding>>>,
    pub status_callback: Arc<RwLock<Option<StatusCallback>>>,
}

impl CallbackRegistry {
    pub fn new() -> Self {
        Self {
            bindings: Arc::new(RwLock::new(Vec::new())),
            status_callback: Arc::new(RwLock::new(None)),
        }
    }
}
