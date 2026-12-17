//! Bounded concurrent PKCE flow verifier storage (`auth.sign_in.concurrent_pkce_flows`).
//!
//! Instead of overwriting a single verifier key whenever a user opens multiple
//! sign-in tabs or starts concurrent OAuth / SSO / magic-link flows, PKCE
//! verifiers are stored in a bounded ring of up to [`MAX_CONCURRENT_PKCE_FLOWS`]
//! entries keyed by a randomly generated `flow_id`.
//!
//! The slot eviction and lookup invariants are formally verified in
//! `formal/lean/SupabaseFormal/TraceAndPkce.lean` and differentially tested in
//! CI (`make lean`).

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::{Deserialize, Serialize};

/// Maximum number of concurrent PKCE code verifiers retained in storage.
/// Starting a new flow beyond this ceiling evicts the oldest entry (FIFO).
pub const MAX_CONCURRENT_PKCE_FLOWS: usize = 8;

/// Suffix used by legacy single-slot password-recovery verifiers.
pub(crate) const LEGACY_RECOVERY_SUFFIX: &str = "PASSWORD_RECOVERY";

/// A single pending PKCE flow entry persisted inside [`PkceSlotStore`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PkceFlowEntry {
    /// Unique identifier for this PKCE flow (`""` for legacy single-slot imports).
    pub flow_id: String,
    /// The secret PKCE code verifier sent during `exchange_code_for_session`.
    pub verifier: String,
    /// `true` if this flow was started by `reset_password_for_email`.
    #[serde(default)]
    pub recovery: bool,
}

/// Bounded multi-slot PKCE verifier store serialized under `<storage_key>-code-verifier`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PkceSlotStore {
    /// Pending flows ordered from oldest (index `0`) to newest (last element).
    pub entries: Vec<PkceFlowEntry>,
}

impl PkceSlotStore {
    /// Parse a stored value from [`SessionStore`](crate::SessionStore).
    ///
    /// Supports both the current JSON multi-slot format and legacy plain-string
    /// verifiers (`"<verifier>"` or `"<verifier>/PASSWORD_RECOVERY"`).
    pub fn parse(raw: &str) -> Self {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Self::default();
        }
        if trimmed.starts_with('{') {
            if let Ok(mut store) = serde_json::from_str::<Self>(trimmed) {
                if store.entries.len() > MAX_CONCURRENT_PKCE_FLOWS {
                    let drop_count = store.entries.len() - MAX_CONCURRENT_PKCE_FLOWS;
                    store.entries.drain(0..drop_count);
                }
                return store;
            }
        }
        // Legacy single-slot format: "<verifier>" or "<verifier>/PASSWORD_RECOVERY".
        let (verifier, suffix) = match trimmed.split_once('/') {
            Some((v, s)) => (v, Some(s)),
            None => (trimmed, None),
        };
        if verifier.is_empty() {
            return Self::default();
        }
        Self {
            entries: vec![PkceFlowEntry {
                flow_id: String::new(),
                verifier: verifier.to_string(),
                recovery: matches!(suffix, Some("recovery") | Some(LEGACY_RECOVERY_SUFFIX)),
            }],
        }
    }

    /// Serialize the store into a compact JSON string for persistence.
    pub fn encode(&self) -> Option<String> {
        if self.entries.is_empty() {
            return None;
        }
        serde_json::to_string(self).ok()
    }

    /// Insert a new PKCE flow entry, replacing any existing entry with the same
    /// `flow_id` and evicting the oldest entry if the store exceeds
    /// [`MAX_CONCURRENT_PKCE_FLOWS`].
    pub fn insert(&mut self, flow_id: String, verifier: String, recovery: bool) {
        self.entries.retain(|e| e.flow_id != flow_id);
        self.entries.push(PkceFlowEntry {
            flow_id,
            verifier,
            recovery,
        });
        while self.entries.len() > MAX_CONCURRENT_PKCE_FLOWS {
            self.entries.remove(0);
        }
    }

    /// Consume and return the entry for `flow_id`, or the most recently started
    /// flow when `flow_id` is `None`. Other concurrent flows remain intact.
    pub fn take(&mut self, flow_id: Option<&str>) -> Option<PkceFlowEntry> {
        match flow_id {
            Some(id) => {
                let pos = self.entries.iter().position(|e| e.flow_id == id)?;
                Some(self.entries.remove(pos))
            }
            None => self.entries.pop(),
        }
    }

    /// Remove a specific flow by `flow_id` (e.g. if flow initiation failed).
    pub fn remove_flow(&mut self, flow_id: &str) -> bool {
        let before = self.entries.len();
        self.entries.retain(|e| e.flow_id != flow_id);
        self.entries.len() != before
    }

    /// Number of currently stored concurrent PKCE flows.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no pending PKCE flows are stored.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Generate a fresh, URL-safe random `flow_id` (128 bits of entropy).
pub fn generate_flow_id() -> String {
    let mut bytes = [0u8; 16];
    let _ = getrandom::fill(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_fifo_eviction_and_out_of_order_consumption() {
        let mut store = PkceSlotStore::default();
        for i in 0..12 {
            store.insert(format!("flow-{i}"), format!("ver-{i}"), i % 2 == 1);
            assert!(store.len() <= MAX_CONCURRENT_PKCE_FLOWS);
        }
        assert_eq!(store.len(), MAX_CONCURRENT_PKCE_FLOWS);
        // Oldest 4 flows (0..4) evicted; 4..12 retained.
        assert!(store.take(Some("flow-0")).is_none());
        assert!(store.take(Some("flow-3")).is_none());

        // Consume middle flow out-of-order without disturbing siblings.
        let mid = store.take(Some("flow-6")).unwrap();
        assert_eq!(mid.verifier, "ver-6");
        assert!(!mid.recovery);
        assert_eq!(store.len(), MAX_CONCURRENT_PKCE_FLOWS - 1);

        // `None` consumes the latest started flow (`flow-11`).
        let latest = store.take(None).unwrap();
        assert_eq!(latest.flow_id, "flow-11");
        assert!(latest.recovery);

        // Round-trip encode/parse
        let encoded = store.encode().unwrap();
        let parsed = PkceSlotStore::parse(&encoded);
        assert_eq!(parsed, store);
    }

    #[test]
    fn parses_legacy_single_verifier_and_recovery_suffix() {
        let plain = PkceSlotStore::parse("legacy-verifier-abc");
        assert_eq!(plain.len(), 1);
        assert_eq!(plain.entries[0].verifier, "legacy-verifier-abc");
        assert!(!plain.entries[0].recovery);

        let rec = PkceSlotStore::parse("legacy-verifier-xyz/PASSWORD_RECOVERY");
        assert_eq!(rec.len(), 1);
        assert_eq!(rec.entries[0].verifier, "legacy-verifier-xyz");
        assert!(rec.entries[0].recovery);
    }
}
