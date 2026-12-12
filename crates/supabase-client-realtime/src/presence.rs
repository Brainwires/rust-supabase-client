use serde_json::Value;

use crate::types::{PresenceDiff, PresenceEntry, PresenceMeta, PresenceState};

/// Apply a full presence_state message from the server.
/// Returns the new complete state.
pub(crate) fn apply_state(raw: Value) -> PresenceState {
    // The server sends presence_state as: { "key": { "metas": [...] }, ... }
    let mut state = PresenceState::new();
    if let Value::Object(map) = raw {
        for (key, entry_val) in map {
            if let Ok(entry) = serde_json::from_value::<PresenceEntry>(entry_val) {
                state.insert(key, entry.metas);
            }
        }
    }
    state
}

/// `(key, metas)` pairs that joined or left.
pub(crate) type PresenceChanges = Vec<(String, Vec<PresenceMeta>)>;

fn refs(metas: &[PresenceMeta]) -> Vec<&str> {
    metas.iter().filter_map(|m| m.phx_ref.as_deref()).collect()
}

/// Replace the current state with a full `presence_state` from the server.
/// Returns (joins, leaves) relative to the previous state, compared by
/// `phx_ref` per key (realtime-js `syncState`).
pub(crate) fn sync_state(
    current: &mut PresenceState,
    new_state: PresenceState,
) -> (PresenceChanges, PresenceChanges) {
    let mut joins = Vec::new();
    let mut leaves = Vec::new();

    for (key, cur_metas) in current.iter() {
        if !new_state.contains_key(key) {
            leaves.push((key.clone(), cur_metas.clone()));
        }
    }
    for (key, new_metas) in &new_state {
        match current.get(key) {
            Some(cur_metas) => {
                let cur_refs = refs(cur_metas);
                let new_refs = refs(new_metas);
                let joined: Vec<PresenceMeta> = new_metas
                    .iter()
                    .filter(|m| m.phx_ref.as_deref().is_none_or(|r| !cur_refs.contains(&r)))
                    .cloned()
                    .collect();
                let left: Vec<PresenceMeta> = cur_metas
                    .iter()
                    .filter(|m| m.phx_ref.as_deref().is_none_or(|r| !new_refs.contains(&r)))
                    .cloned()
                    .collect();
                if !joined.is_empty() {
                    joins.push((key.clone(), joined));
                }
                if !left.is_empty() {
                    leaves.push((key.clone(), left));
                }
            }
            None => joins.push((key.clone(), new_metas.clone())),
        }
    }

    *current = new_state;
    (joins, leaves)
}

/// Apply a presence_diff to the current state.
/// Returns (joins, leaves) as vectors of (key, metas) for callback dispatch.
pub(crate) fn apply_diff(
    current: &mut PresenceState,
    diff: PresenceDiff,
) -> (PresenceChanges, PresenceChanges) {
    let mut joins = Vec::new();
    let mut leaves = Vec::new();

    // Process joins: a meta re-sent with a phx_ref we already hold replaces
    // the one we have instead of being added twice (realtime-js syncDiff).
    for (key, entry) in diff.joins {
        joins.push((key.clone(), entry.metas.clone()));
        let metas = current.entry(key).or_default();
        let joined_refs = refs(&entry.metas)
            .into_iter()
            .map(str::to_owned)
            .collect::<Vec<_>>();
        metas.retain(|m| {
            m.phx_ref
                .as_deref()
                .is_none_or(|r| !joined_refs.iter().any(|j| j == r))
        });
        metas.extend(entry.metas);
    }

    // Process leaves: remove metas from state
    for (key, entry) in diff.leaves {
        leaves.push((key.clone(), entry.metas.clone()));
        if let Some(metas) = current.get_mut(&key) {
            // Remove metas that match by phx_ref
            let leave_refs: Vec<_> = entry
                .metas
                .iter()
                .filter_map(|m| m.phx_ref.as_ref())
                .collect();
            metas.retain(|m| m.phx_ref.as_ref().is_none_or(|r| !leave_refs.contains(&r)));
            if metas.is_empty() {
                current.remove(&key);
            }
        }
    }

    (joins, leaves)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::collections::HashMap;

    #[test]
    fn test_apply_state_from_raw() {
        let raw = json!({
            "user1": {
                "metas": [
                    {"phx_ref": "ref1", "online_at": "2024-01-01"}
                ]
            },
            "user2": {
                "metas": [
                    {"phx_ref": "ref2", "status": "away"}
                ]
            }
        });

        let state = apply_state(raw);
        assert_eq!(state.len(), 2);
        assert!(state.contains_key("user1"));
        assert!(state.contains_key("user2"));
        assert_eq!(state["user1"].len(), 1);
        assert_eq!(state["user1"][0].phx_ref.as_deref(), Some("ref1"));
    }

    #[test]
    fn test_apply_state_empty() {
        let state = apply_state(json!({}));
        assert!(state.is_empty());
    }

    #[test]
    fn test_apply_diff_joins() {
        let mut state = PresenceState::new();
        let diff = PresenceDiff {
            joins: {
                let mut m = HashMap::new();
                m.insert(
                    "user1".to_string(),
                    PresenceEntry {
                        metas: vec![PresenceMeta {
                            phx_ref: Some("ref1".to_string()),
                            phx_ref_prev: None,
                            data: json!({"online": true}),
                        }],
                    },
                );
                m
            },
            leaves: HashMap::new(),
        };

        let (joins, leaves) = apply_diff(&mut state, diff);
        assert_eq!(joins.len(), 1);
        assert_eq!(joins[0].0, "user1");
        assert!(leaves.is_empty());
        assert_eq!(state.len(), 1);
        assert_eq!(state["user1"].len(), 1);
    }

    #[test]
    fn test_apply_diff_leaves() {
        let mut state = PresenceState::new();
        state.insert(
            "user1".to_string(),
            vec![PresenceMeta {
                phx_ref: Some("ref1".to_string()),
                phx_ref_prev: None,
                data: json!({"online": true}),
            }],
        );

        let diff = PresenceDiff {
            joins: HashMap::new(),
            leaves: {
                let mut m = HashMap::new();
                m.insert(
                    "user1".to_string(),
                    PresenceEntry {
                        metas: vec![PresenceMeta {
                            phx_ref: Some("ref1".to_string()),
                            phx_ref_prev: None,
                            data: json!({}),
                        }],
                    },
                );
                m
            },
        };

        let (joins, leaves) = apply_diff(&mut state, diff);
        assert!(joins.is_empty());
        assert_eq!(leaves.len(), 1);
        assert_eq!(leaves[0].0, "user1");
        // user1 should be removed since all metas were removed
        assert!(state.is_empty());
    }

    #[test]
    fn test_apply_diff_partial_leave() {
        let mut state = PresenceState::new();
        state.insert(
            "user1".to_string(),
            vec![
                PresenceMeta {
                    phx_ref: Some("ref1".to_string()),
                    phx_ref_prev: None,
                    data: json!({"device": "phone"}),
                },
                PresenceMeta {
                    phx_ref: Some("ref2".to_string()),
                    phx_ref_prev: None,
                    data: json!({"device": "laptop"}),
                },
            ],
        );

        let diff = PresenceDiff {
            joins: HashMap::new(),
            leaves: {
                let mut m = HashMap::new();
                m.insert(
                    "user1".to_string(),
                    PresenceEntry {
                        metas: vec![PresenceMeta {
                            phx_ref: Some("ref1".to_string()),
                            phx_ref_prev: None,
                            data: json!({}),
                        }],
                    },
                );
                m
            },
        };

        let (_, _) = apply_diff(&mut state, diff);
        // user1 should still exist with one meta
        assert_eq!(state.len(), 1);
        assert_eq!(state["user1"].len(), 1);
        assert_eq!(state["user1"][0].phx_ref.as_deref(), Some("ref2"));
    }

    fn meta(phx_ref: &str, data: serde_json::Value) -> PresenceMeta {
        PresenceMeta {
            phx_ref: Some(phx_ref.to_string()),
            phx_ref_prev: None,
            data,
        }
    }

    #[test]
    fn test_apply_diff_join_dedups_by_phx_ref() {
        let mut state = PresenceState::new();
        state.insert("user1".to_string(), vec![meta("ref1", json!({"v": 1}))]);
        let diff = PresenceDiff {
            joins: HashMap::from([(
                "user1".to_string(),
                PresenceEntry {
                    metas: vec![meta("ref1", json!({"v": 2})), meta("ref2", json!({}))],
                },
            )]),
            leaves: HashMap::new(),
        };
        apply_diff(&mut state, diff);
        assert_eq!(state["user1"].len(), 2, "{:?}", state["user1"]);
        assert_eq!(state["user1"][0].phx_ref.as_deref(), Some("ref1"));
        assert_eq!(state["user1"][0].data["v"], 2, "re-sent meta replaces");
        assert_eq!(state["user1"][1].phx_ref.as_deref(), Some("ref2"));
    }

    #[test]
    fn test_sync_state_reports_joins_and_leaves() {
        let mut state = PresenceState::new();
        state.insert(
            "a".to_string(),
            vec![meta("a1", json!({})), meta("a2", json!({}))],
        );
        state.insert("gone".to_string(), vec![meta("g1", json!({}))]);

        let mut new_state = PresenceState::new();
        new_state.insert(
            "a".to_string(),
            vec![meta("a2", json!({})), meta("a3", json!({}))],
        );
        new_state.insert("fresh".to_string(), vec![meta("f1", json!({}))]);

        let (mut joins, mut leaves) = sync_state(&mut state, new_state);
        joins.sort_by(|x, y| x.0.cmp(&y.0));
        leaves.sort_by(|x, y| x.0.cmp(&y.0));
        assert_eq!(joins.len(), 2);
        assert_eq!(joins[0].0, "a");
        assert_eq!(joins[0].1[0].phx_ref.as_deref(), Some("a3"));
        assert_eq!(joins[1].0, "fresh");
        assert_eq!(leaves.len(), 2);
        assert_eq!(leaves[0].0, "a");
        assert_eq!(leaves[0].1[0].phx_ref.as_deref(), Some("a1"));
        assert_eq!(leaves[1].0, "gone");
        assert_eq!(state.len(), 2);
        assert_eq!(state["a"].len(), 2);
    }
}
