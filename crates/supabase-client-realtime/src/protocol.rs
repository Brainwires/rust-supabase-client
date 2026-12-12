use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{json, Value};

use crate::types::{JoinPayload, PhoenixMessage};

/// Atomic counter for generating unique message reference IDs.
pub(crate) struct RefCounter {
    counter: AtomicU64,
}

impl RefCounter {
    pub fn new() -> Self {
        Self {
            counter: AtomicU64::new(1),
        }
    }

    pub fn next(&self) -> String {
        self.counter.fetch_add(1, Ordering::Relaxed).to_string()
    }
}

/// Where the `build_*` functions take their message refs from: the client's
/// shared [`RefCounter`] (`&RefCounter`), or the sans-IO machine's plain
/// `u64` counter (`&mut u64`), which needs no atomics because the machine
/// has one owner.
pub(crate) trait RefSource {
    /// The next unused ref, as the decimal string the wire carries.
    fn next_ref(&mut self) -> String;
}

impl RefSource for &RefCounter {
    fn next_ref(&mut self) -> String {
        RefCounter::next(self)
    }
}

impl RefSource for &mut u64 {
    fn next_ref(&mut self) -> String {
        let reference = **self;
        **self = reference.wrapping_add(1);
        reference.to_string()
    }
}

/// Build a heartbeat message (sent to topic "phoenix").
pub(crate) fn build_heartbeat(mut refs: impl RefSource) -> PhoenixMessage {
    PhoenixMessage {
        event: "heartbeat".to_string(),
        topic: "phoenix".to_string(),
        payload: json!({}),
        msg_ref: Some(refs.next_ref()),
        join_ref: None,
    }
}

/// Build a phx_join message for a channel.
pub(crate) fn build_join(
    topic: &str,
    join_payload: &JoinPayload,
    mut refs: impl RefSource,
) -> PhoenixMessage {
    let ref_id = refs.next_ref();
    PhoenixMessage {
        event: "phx_join".to_string(),
        topic: topic.to_string(),
        payload: serde_json::to_value(join_payload).unwrap_or(json!({})),
        msg_ref: Some(ref_id.clone()),
        join_ref: Some(ref_id),
    }
}

/// Build a phx_leave message for a channel.
pub(crate) fn build_leave(topic: &str, join_ref: &str, mut refs: impl RefSource) -> PhoenixMessage {
    PhoenixMessage {
        event: "phx_leave".to_string(),
        topic: topic.to_string(),
        payload: json!({}),
        msg_ref: Some(refs.next_ref()),
        join_ref: Some(join_ref.to_string()),
    }
}

/// Build a broadcast message.
pub(crate) fn build_broadcast(
    topic: &str,
    event: &str,
    payload: Value,
    join_ref: &str,
    mut refs: impl RefSource,
) -> PhoenixMessage {
    PhoenixMessage {
        event: "broadcast".to_string(),
        topic: topic.to_string(),
        payload: json!({
            "event": event,
            "payload": payload,
            "type": "broadcast",
        }),
        msg_ref: Some(refs.next_ref()),
        join_ref: Some(join_ref.to_string()),
    }
}

/// Build a presence track message.
pub(crate) fn build_presence_track(
    topic: &str,
    payload: Value,
    join_ref: &str,
    mut refs: impl RefSource,
) -> PhoenixMessage {
    PhoenixMessage {
        event: "presence".to_string(),
        topic: topic.to_string(),
        payload: json!({
            "type": "presence",
            "event": "track",
            "payload": payload,
        }),
        msg_ref: Some(refs.next_ref()),
        join_ref: Some(join_ref.to_string()),
    }
}

/// Build a presence untrack message.
pub(crate) fn build_presence_untrack(
    topic: &str,
    join_ref: &str,
    mut refs: impl RefSource,
) -> PhoenixMessage {
    PhoenixMessage {
        event: "presence".to_string(),
        topic: topic.to_string(),
        payload: json!({
            "type": "presence",
            "event": "untrack",
        }),
        msg_ref: Some(refs.next_ref()),
        join_ref: Some(join_ref.to_string()),
    }
}

/// Build an access_token refresh message.
pub(crate) fn build_access_token(
    topic: &str,
    token: &str,
    join_ref: &str,
    mut refs: impl RefSource,
) -> PhoenixMessage {
    PhoenixMessage {
        event: "access_token".to_string(),
        topic: topic.to_string(),
        payload: json!({ "access_token": token }),
        msg_ref: Some(refs.next_ref()),
        join_ref: Some(join_ref.to_string()),
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
pub(crate) mod tests {
    use super::*;
    use crate::types::{BroadcastConfig, JoinConfig, PresenceConfig};
    use proptest::prelude::*;

    /// Arbitrary JSON values. Floats are multiples of 1/8, which serde_json
    /// prints and parses back exactly.
    pub(crate) fn arb_json() -> impl Strategy<Value = Value> {
        let leaf = prop_oneof![
            Just(Value::Null),
            any::<bool>().prop_map(Value::Bool),
            any::<i64>().prop_map(Value::from),
            any::<u64>().prop_map(Value::from),
            (-1_000_000i32..1_000_000).prop_map(|n| Value::from(f64::from(n) / 8.0)),
            any::<String>().prop_map(Value::String),
        ];
        leaf.prop_recursive(4, 64, 8, |inner| {
            prop_oneof![
                prop::collection::vec(inner.clone(), 0..6).prop_map(Value::Array),
                prop::collection::hash_map(any::<String>(), inner, 0..6)
                    .prop_map(|m| Value::Object(m.into_iter().collect())),
            ]
        })
    }

    fn arb_message() -> impl Strategy<Value = PhoenixMessage> {
        (
            any::<String>(),
            any::<String>(),
            arb_json(),
            proptest::option::of(any::<String>()),
            proptest::option::of(any::<String>()),
        )
            .prop_map(
                |(event, topic, payload, msg_ref, join_ref)| PhoenixMessage {
                    event,
                    topic,
                    payload,
                    msg_ref,
                    join_ref,
                },
            )
    }

    proptest! {
        /// decode(encode(x)) == x for the frames the client writes and reads
        /// (`send_message` encodes with `to_string`, the reader decodes with
        /// `from_str`).
        #[test]
        fn phoenix_frame_round_trips(msg in arb_message()) {
            let text = serde_json::to_string(&msg).unwrap();
            let back: PhoenixMessage = serde_json::from_str(&text).unwrap();
            prop_assert_eq!(&back.event, &msg.event);
            prop_assert_eq!(&back.topic, &msg.topic);
            prop_assert_eq!(&back.payload, &msg.payload);
            prop_assert_eq!(&back.msg_ref, &msg.msg_ref);
            prop_assert_eq!(&back.join_ref, &msg.join_ref);
        }

        /// The frame decoder returns an error on garbage, it never panics.
        #[test]
        fn phoenix_frame_decoder_never_panics(text in any::<String>()) {
            let _ = serde_json::from_str::<PhoenixMessage>(&text);
        }

        /// Same for JSON that is well-formed but not necessarily a frame.
        #[test]
        fn phoenix_frame_decoder_never_panics_on_json(value in arb_json()) {
            let _ = serde_json::from_str::<PhoenixMessage>(&value.to_string());
        }
    }

    #[test]
    fn ref_counter_is_monotonic_from_one() {
        let refs = RefCounter::new();
        assert_eq!(refs.next(), "1");
        assert_eq!(refs.next(), "2");
        assert_eq!(refs.next(), "3");
    }

    #[test]
    fn heartbeat_frame() {
        let refs = RefCounter::new();
        let hb = build_heartbeat(&refs);
        assert_eq!(
            serde_json::to_value(&hb).unwrap(),
            json!({"event": "heartbeat", "topic": "phoenix", "payload": {}, "ref": "1", "join_ref": null})
        );
    }

    #[test]
    fn join_frame_uses_its_ref_as_join_ref() {
        let refs = RefCounter::new();
        refs.next();
        let payload = JoinPayload {
            config: JoinConfig {
                broadcast: BroadcastConfig::default(),
                presence: PresenceConfig::default(),
                postgres_changes: vec![],
                private: false,
            },
            access_token: Some("jwt".into()),
        };
        let join = build_join("realtime:room", &payload, &refs);
        assert_eq!(join.event, "phx_join");
        assert_eq!(join.topic, "realtime:room");
        assert_eq!(join.msg_ref.as_deref(), Some("2"));
        assert_eq!(join.join_ref.as_deref(), Some("2"));
        assert_eq!(join.payload, serde_json::to_value(&payload).unwrap());
        assert_eq!(join.payload["access_token"], "jwt");
    }

    #[test]
    fn channel_frames_carry_topic_join_ref_and_fresh_ref() {
        let refs = RefCounter::new();
        let frames = [
            (
                build_leave("realtime:room", "7", &refs),
                "phx_leave",
                json!({}),
            ),
            (
                build_broadcast("realtime:room", "cursor", json!({"x": 1}), "7", &refs),
                "broadcast",
                json!({"type": "broadcast", "event": "cursor", "payload": {"x": 1}}),
            ),
            (
                build_presence_track("realtime:room", json!({"status": "online"}), "7", &refs),
                "presence",
                json!({"type": "presence", "event": "track", "payload": {"status": "online"}}),
            ),
            (
                build_presence_untrack("realtime:room", "7", &refs),
                "presence",
                json!({"type": "presence", "event": "untrack"}),
            ),
            (
                build_access_token("realtime:room", "jwt-2", "7", &refs),
                "access_token",
                json!({"access_token": "jwt-2"}),
            ),
        ];
        for (n, (frame, event, payload)) in frames.into_iter().enumerate() {
            assert_eq!(frame.event, event);
            assert_eq!(frame.topic, "realtime:room");
            assert_eq!(frame.payload, payload, "{event}");
            assert_eq!(frame.join_ref.as_deref(), Some("7"));
            assert_eq!(frame.msg_ref, Some((n + 1).to_string()));
        }
    }
}
