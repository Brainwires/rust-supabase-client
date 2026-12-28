use std::collections::HashMap;

use serde_json::{json, Value};
use tracing::warn;

use crate::types::{
    JoinPayload, PhoenixMessage, PostgresChangePayload, PostgresChangesEvent, PostgresChangesFilter,
};

/// Where the `build_*` functions take their message refs from: the sans-IO
/// machine's plain `u64` counter (`&mut u64`), which needs no atomics because
/// the machine has one owner.
pub(crate) trait RefSource {
    /// The next unused ref, as the decimal string the wire carries.
    fn next_ref(&mut self) -> String;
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

// ── Replies ───────────────────────────────────────────────────────────────────
//
// Pure readers of `phx_reply` frames, shared by the client and the sans-IO
// machine.

/// The `status` of a reply (`"ok"`, `"error"`), or `""` when absent.
pub(crate) fn reply_status(reply: &PhoenixMessage) -> &str {
    reply
        .payload
        .get("status")
        .and_then(|s| s.as_str())
        .unwrap_or("")
}

/// Human-readable reason of an error reply: `response.reason`, otherwise
/// the whole response.
pub(crate) fn reply_error_reason(reply: &PhoenixMessage) -> String {
    let response = reply.payload.get("response");
    response
        .and_then(|r| r.get("reason"))
        .and_then(|r| r.as_str())
        .map(str::to_owned)
        .or_else(|| {
            response
                .filter(|r| !r.is_null() && r.as_object().is_none_or(|o| !o.is_empty()))
                .map(|r| r.to_string())
        })
        .unwrap_or_else(|| "unknown".to_string())
}

/// The reason reported when the server's `postgres_changes` list does not
/// match the client's bindings.
pub(crate) const BINDING_MISMATCH: &str =
    "mismatch between server and client bindings for postgres changes";

/// The server's `postgres_changes` list in an `ok` join reply, if any.
pub(crate) fn join_reply_bindings(reply: &PhoenixMessage) -> Option<&Vec<Value>> {
    reply
        .payload
        .get("response")
        .and_then(|r| r.get("postgres_changes"))
        .and_then(|pc| pc.as_array())
}

/// Match the server's `postgres_changes` list (join reply) against the
/// client's filters by position, as realtime-js does, and collect the
/// server ids. The server echoes event/schema/table/filter with an `id`
/// added; every field must agree. No list from the server means no
/// postgres_changes bindings to validate.
pub(crate) fn match_server_bindings(
    client: &[PostgresChangesFilter],
    server: Option<&Vec<Value>>,
) -> Result<HashMap<u64, usize>, String> {
    let mut id_map = HashMap::new();
    let Some(server) = server else {
        return Ok(id_map);
    };
    let field = |entry: &Value, name: &str| -> Option<String> {
        entry.get(name).and_then(|v| v.as_str()).map(str::to_owned)
    };
    // `None` and `"*"` both mean "all tables"; an absent filter is no filter.
    let norm = |v: Option<String>| v.filter(|s| !s.is_empty() && s != "*");

    for (index, filter) in client.iter().enumerate() {
        let Some(entry) = server.get(index) else {
            return Err(BINDING_MISMATCH.to_string());
        };
        let event_ok = field(entry, "event").is_some_and(|e| e.eq_ignore_ascii_case(&filter.event));
        let schema_ok = field(entry, "schema").is_some_and(|s| s == filter.schema);
        let table_ok = norm(field(entry, "table")) == norm(filter.table.clone());
        let filter_ok = norm(field(entry, "filter")) == norm(filter.filter.clone());
        if !(event_ok && schema_ok && table_ok && filter_ok) {
            warn!(
                index,
                client = ?filter,
                server = %entry,
                "postgres_changes binding returned by the server does not match the client's"
            );
            return Err(BINDING_MISMATCH.to_string());
        }
        if let Some(server_id) = entry.get("id").and_then(|id| id.as_u64()) {
            id_map.insert(server_id, index);
        }
    }
    Ok(id_map)
}

// ── Incoming events ───────────────────────────────────────────────────────────
//
// Pure readers of server-pushed frames, shared by the client and the
// sans-IO machine so both route exactly alike.

/// Event name and inner payload of an incoming `broadcast` frame. A missing
/// (or non-string) event is `""`; a missing inner payload is `{}`.
pub(crate) fn broadcast_parts(payload: &Value) -> (&str, Value) {
    let event = payload.get("event").and_then(|e| e.as_str()).unwrap_or("");
    let inner = payload.get("payload").cloned().unwrap_or(json!({}));
    (event, inner)
}

/// Whether a broadcast binding for `binding` receives `event`: `"*"`
/// matches every event, anything else matches case-insensitively.
pub(crate) fn broadcast_event_matches(binding: &str, event: &str) -> bool {
    binding == "*" || binding.eq_ignore_ascii_case(event)
}

/// Decode the change of a `postgres_changes` frame: from its `data` field,
/// or from the payload itself when there is no `data` wrapper.
pub(crate) fn decode_postgres_change(
    payload: &Value,
) -> Result<PostgresChangePayload, serde_json::Error> {
    let change_data = payload.get("data").unwrap_or(payload);
    serde_json::from_value(change_data.clone())
}

/// The filter indices a `postgres_changes` frame is for. `None` when the
/// join reply listed no server ids (`map_is_empty`): the event type alone
/// then decides. Otherwise the indices of the numeric `ids` the frame
/// carries that `lookup` knows (none when it carries no `ids` array), as
/// realtime-js does.
pub(crate) fn postgres_change_indices(
    payload: &Value,
    map_is_empty: bool,
    lookup: impl Fn(u64) -> Option<usize>,
) -> Option<Vec<usize>> {
    if map_is_empty {
        return None;
    }
    let ids = payload.get("ids").and_then(|v| v.as_array());
    Some(
        ids.map(|ids| {
            ids.iter()
                .filter_map(|id| id.as_u64())
                .filter_map(&lookup)
                .collect()
        })
        .unwrap_or_default(),
    )
}

/// Whether a `postgres_changes` binding for `event` receives a change of
/// `change_type` (`INSERT` / `UPDATE` / `DELETE`, compared exactly).
pub(crate) fn postgres_event_matches(event: PostgresChangesEvent, change_type: &str) -> bool {
    match event {
        PostgresChangesEvent::All => true,
        PostgresChangesEvent::Insert => change_type == "INSERT",
        PostgresChangesEvent::Update => change_type == "UPDATE",
        PostgresChangesEvent::Delete => change_type == "DELETE",
    }
}

/// The error a `system` frame reports, if its `status` is `"error"`: its
/// `message`, otherwise the whole payload as JSON text.
pub(crate) fn system_error_message(payload: &Value) -> Option<String> {
    if payload.get("status").and_then(|s| s.as_str()) != Some("error") {
        return None;
    }
    Some(
        payload
            .get("message")
            .and_then(|m| m.as_str())
            .map(str::to_owned)
            .unwrap_or_else(|| payload.to_string()),
    )
}

// ── Wire format (protocol 2.0.0) ─────────────────────────────────────────────

/// The kind byte of a server user broadcast frame.
const USER_BROADCAST: u8 = 4;
/// The payload encoding byte of a binary payload.
const ENCODING_BINARY: u8 = 0;
/// The payload encoding byte of a JSON payload.
const ENCODING_JSON: u8 = 1;

/// Encode a message as a text frame: the JSON array
/// `[join_ref, ref, topic, event, payload]`.
pub(crate) fn encode_text(msg: &PhoenixMessage) -> String {
    json!([msg.join_ref, msg.msg_ref, msg.topic, msg.event, msg.payload]).to_string()
}

/// Decode a text frame: the JSON array `[join_ref, ref, topic, event,
/// payload]`. Each ref must be a JSON string or `null`.
pub(crate) fn decode_text(text: &str) -> Result<PhoenixMessage, String> {
    let value: Value = serde_json::from_str(text).map_err(|e| e.to_string())?;
    let Value::Array(items) = value else {
        return Err("expected a JSON array".to_string());
    };
    let Ok([join_ref, msg_ref, topic, event, payload]) = <[Value; 5]>::try_from(items) else {
        return Err("expected a JSON array of 5 elements".to_string());
    };
    let string = |value: Value, field: &str| match value {
        Value::String(text) => Ok(text),
        _ => Err(format!("expected a string for {field}")),
    };
    let reference = |value: Value, field: &str| match value {
        Value::Null => Ok(None),
        Value::String(text) => Ok(Some(text)),
        _ => Err(format!("expected a string or null for {field}")),
    };
    Ok(PhoenixMessage {
        join_ref: reference(join_ref, "join_ref")?,
        msg_ref: reference(msg_ref, "ref")?,
        topic: string(topic, "topic")?,
        event: string(event, "event")?,
        payload,
    })
}

/// Decode a binary frame. The server sends one kind to clients: a user
/// broadcast (kind 4), such as a broadcast sent over HTTP or from the
/// database, which reads as the `broadcast` message a text frame would
/// carry, as supabase-js reads it: `{type, event, payload}`, with `meta`
/// when the frame has metadata.
///
/// A payload in the binary encoding is an error: the broadcast callbacks
/// take JSON.
pub(crate) fn decode_binary(frame: &[u8]) -> Result<PhoenixMessage, String> {
    let [kind, topic_len, event_len, meta_len, encoding, ref rest @ ..] = *frame else {
        return Err(format!("binary frame too short: {} bytes", frame.len()));
    };
    if kind != USER_BROADCAST {
        return Err(format!("unexpected binary frame kind {kind}"));
    }
    let (topic_len, event_len, meta_len) = (
        usize::from(topic_len),
        usize::from(event_len),
        usize::from(meta_len),
    );
    if rest.len() < topic_len + event_len + meta_len {
        return Err("binary frame too short for its field lengths".to_string());
    }
    let (topic, rest) = rest.split_at(topic_len);
    let (event, rest) = rest.split_at(event_len);
    let (meta, payload) = rest.split_at(meta_len);
    let text = |bytes: &[u8], field: &str| {
        std::str::from_utf8(bytes)
            .map(str::to_owned)
            .map_err(|_| format!("{field} is not UTF-8"))
    };
    let json = |bytes: &[u8], field: &str| {
        serde_json::from_slice::<Value>(bytes).map_err(|e| format!("invalid JSON in {field}: {e}"))
    };
    let payload = match encoding {
        ENCODING_JSON => json(payload, "payload")?,
        ENCODING_BINARY => return Err("binary broadcast payloads are not supported".to_string()),
        other => return Err(format!("unknown payload encoding {other}")),
    };
    let mut data = json!({
        "type": "broadcast",
        "event": text(event, "event")?,
        "payload": payload,
    });
    if !meta.is_empty() {
        data["meta"] = json(meta, "metadata")?;
    }
    Ok(PhoenixMessage {
        event: "broadcast".to_string(),
        topic: text(topic, "topic")?,
        payload: data,
        msg_ref: None,
        join_ref: None,
    })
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
        /// (the driver encodes with `encode_text`, the reader decodes with
        /// `decode_text`).
        #[test]
        fn phoenix_frame_round_trips(msg in arb_message()) {
            let text = encode_text(&msg);
            let back = decode_text(&text).unwrap();
            prop_assert_eq!(&back.event, &msg.event);
            prop_assert_eq!(&back.topic, &msg.topic);
            prop_assert_eq!(&back.payload, &msg.payload);
            prop_assert_eq!(&back.msg_ref, &msg.msg_ref);
            prop_assert_eq!(&back.join_ref, &msg.join_ref);
        }

        /// The frame decoder returns an error on garbage, it never panics.
        #[test]
        fn phoenix_frame_decoder_never_panics(text in any::<String>()) {
            let _ = decode_text(&text);
        }

        /// Same for JSON that is well-formed but not necessarily a frame.
        #[test]
        fn phoenix_frame_decoder_never_panics_on_json(value in arb_json()) {
            let _ = decode_text(&value.to_string());
        }

        /// The binary decoder returns an error on garbage, it never panics.
        #[test]
        fn binary_frame_decoder_never_panics(frame in prop::collection::vec(any::<u8>(), 0..64)) {
            let _ = decode_binary(&frame);
        }

        /// Same for frames with a user broadcast header.
        #[test]
        fn binary_frame_decoder_never_panics_on_user_broadcasts(
            header in prop::array::uniform4(any::<u8>()),
            body in prop::collection::vec(any::<u8>(), 0..64),
        ) {
            let mut frame = vec![USER_BROADCAST];
            frame.extend(header);
            frame.extend(body);
            let _ = decode_binary(&frame);
        }
    }

    /// A user broadcast frame as the server writes it.
    fn user_broadcast(
        topic: &str,
        event: &str,
        meta: &[u8],
        encoding: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut frame = vec![
            USER_BROADCAST,
            topic.len() as u8,
            event.len() as u8,
            meta.len() as u8,
            encoding,
        ];
        frame.extend(topic.as_bytes());
        frame.extend(event.as_bytes());
        frame.extend(meta);
        frame.extend(payload);
        frame
    }

    #[test]
    fn text_frames_are_written_as_an_array() {
        let mut refs = 1u64;
        let hb = build_heartbeat(&mut refs);
        assert_eq!(encode_text(&hb), r#"[null,"1","phoenix","heartbeat",{}]"#);
    }

    #[test]
    fn reads_a_text_frame_array() {
        let msg = decode_text(r#"["1","2","realtime:room","phx_reply",{"status":"ok"}]"#).unwrap();
        assert_eq!(msg.join_ref.as_deref(), Some("1"));
        assert_eq!(msg.msg_ref.as_deref(), Some("2"));
        assert_eq!(msg.topic, "realtime:room");
        assert_eq!(msg.event, "phx_reply");
        assert_eq!(msg.payload, json!({"status": "ok"}));
    }

    #[test]
    fn reads_null_refs_as_none() {
        let msg = decode_text(r#"[null,null,"realtime:room","broadcast",{}]"#).unwrap();
        assert_eq!((msg.join_ref, msg.msg_ref), (None, None));
    }

    #[test]
    fn rejects_text_frames_that_are_not_a_five_element_array() {
        for text in [
            r#"{"event":"broadcast","topic":"realtime:room","payload":{},"ref":null}"#,
            "[]",
            r#"[null,null,"realtime:room","broadcast"]"#,
            r#"[null,null,"realtime:room","broadcast",{},{}]"#,
            "not json",
        ] {
            assert!(decode_text(text).is_err(), "{text}");
        }
    }

    #[test]
    fn rejects_a_topic_or_an_event_that_is_not_a_string() {
        assert!(decode_text(r#"[null,null,1,"broadcast",{}]"#).is_err());
        assert!(decode_text(r#"[null,null,"realtime:room",2,{}]"#).is_err());
    }

    #[test]
    fn rejects_a_ref_that_is_not_a_string_or_null() {
        assert!(decode_text(r#"[7,null,"realtime:room","broadcast",{}]"#).is_err());
        assert!(decode_text(r#"[null,7,"realtime:room","broadcast",{}]"#).is_err());
        assert!(decode_text(r#"[true,null,"realtime:room","broadcast",{}]"#).is_err());
        assert!(decode_text(r#"[null,{},"realtime:room","broadcast",{}]"#).is_err());
    }

    #[test]
    fn reads_a_user_broadcast_as_a_broadcast_message() {
        let frame = user_broadcast(
            "realtime:room",
            "chat",
            b"",
            ENCODING_JSON,
            br#"{"msg":"hi"}"#,
        );
        let msg = decode_binary(&frame).unwrap();
        assert_eq!(msg.event, "broadcast");
        assert_eq!(msg.topic, "realtime:room");
        assert_eq!((msg.join_ref, msg.msg_ref), (None, None));
        assert_eq!(
            msg.payload,
            json!({"type": "broadcast", "event": "chat", "payload": {"msg": "hi"}})
        );
    }

    #[test]
    fn reads_the_metadata_of_a_user_broadcast() {
        let frame = user_broadcast(
            "realtime:room",
            "chat",
            br#"{"id":"7"}"#,
            ENCODING_JSON,
            b"{}",
        );
        let msg = decode_binary(&frame).unwrap();
        assert_eq!(msg.payload["meta"], json!({"id": "7"}));
    }

    #[test]
    fn reads_a_user_broadcast_payload_that_is_not_an_object() {
        let frame = user_broadcast("realtime:room", "chat", b"", ENCODING_JSON, b"[1,2]");
        let msg = decode_binary(&frame).unwrap();
        assert_eq!(msg.payload["payload"], json!([1, 2]));
    }

    #[test]
    fn rejects_a_user_broadcast_with_a_binary_payload() {
        let frame = user_broadcast("realtime:room", "chat", b"", ENCODING_BINARY, &[0, 159]);
        assert!(decode_binary(&frame).is_err());
    }

    #[test]
    fn rejects_an_unknown_payload_encoding() {
        let frame = user_broadcast("realtime:room", "chat", b"", 9, b"{}");
        assert!(decode_binary(&frame).is_err());
    }

    #[test]
    fn rejects_a_binary_frame_of_another_kind() {
        let mut frame = user_broadcast("realtime:room", "chat", b"", ENCODING_JSON, b"{}");
        frame[0] = 2;
        assert!(decode_binary(&frame).is_err());
    }

    #[test]
    fn rejects_a_binary_frame_shorter_than_its_header() {
        assert!(decode_binary(&[USER_BROADCAST, 1, 1, 0]).is_err());
    }

    #[test]
    fn rejects_a_binary_frame_shorter_than_its_field_lengths() {
        let mut frame = user_broadcast("realtime:room", "chat", b"", ENCODING_JSON, b"");
        frame[1] = 200;
        assert!(decode_binary(&frame).is_err());
    }

    #[test]
    fn rejects_a_topic_that_is_not_utf8() {
        let mut frame = user_broadcast("ab", "chat", b"", ENCODING_JSON, b"{}");
        frame[5] = 0xff;
        assert!(decode_binary(&frame).is_err());
    }

    #[test]
    fn rejects_invalid_json_in_a_payload_or_metadata() {
        let payload = user_broadcast("realtime:room", "chat", b"", ENCODING_JSON, b"{");
        let meta = user_broadcast("realtime:room", "chat", b"{", ENCODING_JSON, b"{}");
        assert!(decode_binary(&payload).is_err());
        assert!(decode_binary(&meta).is_err());
    }

    #[test]
    fn ref_source_is_monotonic_from_one() {
        let mut refs = 1u64;
        assert_eq!((&mut refs).next_ref(), "1");
        assert_eq!((&mut refs).next_ref(), "2");
        assert_eq!((&mut refs).next_ref(), "3");
    }

    #[test]
    fn heartbeat_frame() {
        let mut refs = 1u64;
        let hb = build_heartbeat(&mut refs);
        assert_eq!(
            serde_json::to_value(&hb).unwrap(),
            json!({"event": "heartbeat", "topic": "phoenix", "payload": {}, "ref": "1", "join_ref": null})
        );
    }

    #[test]
    fn join_frame_uses_its_ref_as_join_ref() {
        let mut refs = 2u64;
        let payload = JoinPayload {
            config: JoinConfig {
                broadcast: BroadcastConfig::default(),
                presence: PresenceConfig::default(),
                postgres_changes: vec![],
                private: false,
                postgres_changes_options: None,
            },
            access_token: Some("jwt".into()),
        };
        let join = build_join("realtime:room", &payload, &mut refs);
        assert_eq!(join.event, "phx_join");
        assert_eq!(join.topic, "realtime:room");
        assert_eq!(join.msg_ref.as_deref(), Some("2"));
        assert_eq!(join.join_ref.as_deref(), Some("2"));
        assert_eq!(join.payload, serde_json::to_value(&payload).unwrap());
        assert_eq!(join.payload["access_token"], "jwt");
    }

    #[test]
    fn channel_frames_carry_topic_join_ref_and_fresh_ref() {
        let mut refs = 1u64;
        let frames = [
            (
                build_leave("realtime:room", "7", &mut refs),
                "phx_leave",
                json!({}),
            ),
            (
                build_broadcast("realtime:room", "cursor", json!({"x": 1}), "7", &mut refs),
                "broadcast",
                json!({"type": "broadcast", "event": "cursor", "payload": {"x": 1}}),
            ),
            (
                build_presence_track("realtime:room", json!({"status": "online"}), "7", &mut refs),
                "presence",
                json!({"type": "presence", "event": "track", "payload": {"status": "online"}}),
            ),
            (
                build_presence_untrack("realtime:room", "7", &mut refs),
                "presence",
                json!({"type": "presence", "event": "untrack"}),
            ),
            (
                build_access_token("realtime:room", "jwt-2", "7", &mut refs),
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
