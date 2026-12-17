//! W3C Trace Context (`traceparent` / `tracestate`) propagation, unsampled
//! trace origination for Supabase hosts, URL redaction, and optional
//! OpenTelemetry (`otel` feature) client spans & latency histograms.

use std::future::Future;

use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use url::Url;

/// Standard W3C Trace Context `traceparent` header name.
pub const TRACEPARENT_HEADER: &str = "traceparent";
/// Standard W3C Trace Context `tracestate` header name.
pub const TRACESTATE_HEADER: &str = "tracestate";

/// Exact character length of a W3C `traceparent` version-00 header value:
/// `00-<32-hex>-<16-hex>-<2-hex>`.
pub const TRACEPARENT_LEN: usize = 55;

/// W3C Trace Context (`traceparent` + optional `tracestate`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceContext {
    /// 32 lowercase hex characters (128-bit trace ID, never all zeros).
    pub trace_id: String,
    /// 16 lowercase hex characters (64-bit parent span ID, never all zeros).
    pub span_id: String,
    /// 8-bit trace flags (`0x01` = sampled, `0x00` = unsampled).
    pub trace_flags: u8,
    /// Optional W3C `tracestate` vendor list header value.
    pub trace_state: Option<String>,
}

impl TraceContext {
    /// Construct a validated [`TraceContext`], returning `None` if `trace_id`
    /// or `span_id` violates the W3C Trace Context specification (wrong length,
    /// non-lowercase-hex characters, or all-zero IDs).
    pub fn new(
        trace_id: impl Into<String>,
        span_id: impl Into<String>,
        trace_flags: u8,
        trace_state: Option<String>,
    ) -> Option<Self> {
        let trace_id = trace_id.into();
        let span_id = span_id.into();
        if !is_valid_hex_id(&trace_id, 32) || !is_valid_hex_id(&span_id, 16) {
            return None;
        }
        Some(Self {
            trace_id,
            span_id,
            trace_flags,
            trace_state,
        })
    }

    /// Parse a W3C `traceparent` header value (version `00`).
    ///
    /// Rejects malformed headers, wrong lengths, uppercase/non-hex characters,
    /// and all-zero `trace-id` or `parent-id`.
    pub fn parse_traceparent(raw: &str) -> Option<Self> {
        if raw.len() != TRACEPARENT_LEN {
            return None;
        }
        let parts: Vec<&str> = raw.split('-').collect();
        if parts.len() != 4 {
            return None;
        }
        if parts[0] != "00" {
            return None;
        }
        let trace_id = parts[1];
        let span_id = parts[2];
        let flags_hex = parts[3];
        if !is_valid_hex_id(trace_id, 32)
            || !is_valid_hex_id(span_id, 16)
            || flags_hex.len() != 2
            || !flags_hex.bytes().all(is_lower_hex)
        {
            return None;
        }
        let trace_flags = u8::from_str_radix(flags_hex, 16).ok()?;
        Some(Self {
            trace_id: trace_id.to_string(),
            span_id: span_id.to_string(),
            trace_flags,
            trace_state: None,
        })
    }

    /// Format this context as a W3C `traceparent` header value
    /// (`00-<trace_id>-<span_id>-<flags>`).
    pub fn format_traceparent(&self) -> String {
        format!(
            "00-{}-{}-{:02x}",
            self.trace_id, self.span_id, self.trace_flags
        )
    }

    /// Originate a fresh, **unsampled** (`trace_flags = 0x00`) W3C trace context
    /// using cryptographically secure OS randomness (works on native and `wasm32`).
    pub fn originate_unsampled() -> Self {
        let mut trace_bytes = [0u8; 16];
        let mut span_bytes = [0u8; 8];
        fill_nonzero_random(&mut trace_bytes);
        fill_nonzero_random(&mut span_bytes);
        Self {
            trace_id: encode_lower_hex(&trace_bytes),
            span_id: encode_lower_hex(&span_bytes),
            trace_flags: 0x00,
            trace_state: None,
        }
    }

    /// Return a new [`TraceContext`] sharing this `trace_id`, `trace_flags`, and
    /// `trace_state`, with a newly generated child `span_id`.
    pub fn with_child_span(&self) -> Self {
        let mut span_bytes = [0u8; 8];
        fill_nonzero_random(&mut span_bytes);
        Self {
            trace_id: self.trace_id.clone(),
            span_id: encode_lower_hex(&span_bytes),
            trace_flags: self.trace_flags,
            trace_state: self.trace_state.clone(),
        }
    }

    /// Attach an optional W3C `tracestate` header value.
    pub fn with_trace_state(mut self, state: impl Into<String>) -> Self {
        self.trace_state = Some(state.into());
        self
    }

    /// Whether the W3C sampled flag (`0x01`) is set.
    pub const fn is_sampled(&self) -> bool {
        (self.trace_flags & 0x01) != 0
    }
}

/// Configuration for outgoing W3C Trace Context propagation and origination.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TracePropagationConfig {
    /// Inject `traceparent` / `tracestate` headers when an active trace context
    /// exists (either via [`with_trace_context`] or OpenTelemetry when the
    /// `otel` feature is enabled). Defaults to `true`.
    pub enabled: bool,
    /// When no active trace exists, originate an unsampled (`00-...-00`) W3C
    /// `traceparent` for requests targeting Supabase hosts (or the configured
    /// project host). Defaults to `true`.
    pub originate_for_supabase_hosts: bool,
}

impl Default for TracePropagationConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            originate_for_supabase_hosts: true,
        }
    }
}

impl TracePropagationConfig {
    /// Disable all automatic W3C trace propagation and origination.
    pub const fn disabled() -> Self {
        Self {
            enabled: false,
            originate_for_supabase_hosts: false,
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
tokio::task_local! {
    static ACTIVE_TRACE_CONTEXT: TraceContext;
}

#[cfg(target_arch = "wasm32")]
std::thread_local! {
    static ACTIVE_TRACE_CONTEXT: std::cell::RefCell<Option<TraceContext>> =
        const { std::cell::RefCell::new(None) };
}

/// Run an async future with `ctx` installed as the active W3C trace context for
/// outgoing Supabase HTTP requests made within this task.
pub async fn with_trace_context<F, T>(ctx: TraceContext, fut: F) -> T
where
    F: Future<Output = T>,
{
    #[cfg(not(target_arch = "wasm32"))]
    {
        ACTIVE_TRACE_CONTEXT.scope(ctx, fut).await
    }
    #[cfg(target_arch = "wasm32")]
    {
        let mut fut = Box::pin(fut);
        std::future::poll_fn(|cx| {
            let prev = ACTIVE_TRACE_CONTEXT.with(|cell| cell.borrow_mut().replace(ctx.clone()));
            struct Restore(Option<TraceContext>);
            impl Drop for Restore {
                fn drop(&mut self) {
                    let prev = self.0.take();
                    ACTIVE_TRACE_CONTEXT.with(|cell| {
                        *cell.borrow_mut() = prev;
                    });
                }
            }
            let _guard = Restore(prev);
            fut.as_mut().poll(cx)
        })
        .await
    }
}

/// Return the currently active [`TraceContext`], checking the task-local scope
/// first and (when the `otel` feature is enabled) the active OpenTelemetry span
/// context second.
pub fn current_trace_context() -> Option<TraceContext> {
    #[cfg(not(target_arch = "wasm32"))]
    if let Ok(ctx) = ACTIVE_TRACE_CONTEXT.try_with(Clone::clone) {
        return Some(ctx);
    }
    #[cfg(target_arch = "wasm32")]
    if let Some(ctx) = ACTIVE_TRACE_CONTEXT.with(|cell| cell.borrow().clone()) {
        return Some(ctx);
    }
    #[cfg(feature = "otel")]
    {
        if let Some(ctx) = otel_impl::current_otel_trace_context() {
            return Some(ctx);
        }
    }
    None
}

/// Returns `true` if `url` targets a known Supabase domain (`*.supabase.co`,
/// `*.supabase.in`, `*.supabase.net`, `*.supabase.red`) or matches
/// `configured_project_host`.
pub fn is_supabase_host(url: &Url, configured_project_host: Option<&str>) -> bool {
    let Some(host) = url.host_str() else {
        return false;
    };
    let lower = host.to_ascii_lowercase();
    if let Some(proj) = configured_project_host {
        if lower == proj.to_ascii_lowercase() {
            return true;
        }
    }
    lower == "supabase.co"
        || lower.ends_with(".supabase.co")
        || lower.ends_with(".supabase.in")
        || lower.ends_with(".supabase.net")
        || lower.ends_with(".supabase.red")
}

/// Extract the 32-hex `trace_id` from a `traceparent` header in `headers`, if valid.
pub fn extract_trace_id(headers: &HeaderMap) -> Option<String> {
    headers
        .get(TRACEPARENT_HEADER)
        .and_then(|v| v.to_str().ok())
        .and_then(TraceContext::parse_traceparent)
        .map(|ctx| ctx.trace_id)
}

/// Inject or originate W3C `traceparent` / `tracestate` headers on `headers`
/// for an outgoing request to `url`, returning the effective 32-hex `trace_id`
/// if one is present on the request.
pub fn inject_trace_headers(
    headers: &mut HeaderMap,
    url: &Url,
    config: TracePropagationConfig,
    configured_project_host: Option<&str>,
) -> Option<String> {
    // Respect a caller-supplied traceparent header verbatim.
    if let Some(existing) = extract_trace_id(headers) {
        return Some(existing);
    }
    if !config.enabled {
        return None;
    }

    let ctx = if let Some(active) = current_trace_context() {
        active.with_child_span()
    } else if config.originate_for_supabase_hosts && is_supabase_host(url, configured_project_host)
    {
        TraceContext::originate_unsampled()
    } else {
        return None;
    };

    if let Ok(val) = HeaderValue::from_str(&ctx.format_traceparent()) {
        headers.insert(HeaderName::from_static(TRACEPARENT_HEADER), val);
    }
    if let Some(ref state) = ctx.trace_state {
        if !headers.contains_key(TRACESTATE_HEADER) {
            if let Ok(val) = HeaderValue::from_str(state) {
                headers.insert(HeaderName::from_static(TRACESTATE_HEADER), val);
            }
        }
    }
    Some(ctx.trace_id)
}

/// Redact credentials and query values from `url` for safe observability span
/// attributes (`url.full`) and diagnostic logs.
///
/// Preserves scheme, host, port, path, and query parameter *keys* while
/// replacing every query parameter value with `[REDACTED]` and stripping any
/// userinfo credentials.
pub fn redact_url(url: &Url) -> String {
    let mut clean = url.clone();
    let _ = clean.set_username("");
    let _ = clean.set_password(None);
    clean.set_fragment(None);

    let keys: Vec<String> = clean.query_pairs().map(|(k, _)| k.into_owned()).collect();
    if keys.is_empty() {
        clean.set_query(None);
        clean.to_string()
    } else {
        clean.set_query(None);
        let base = clean.to_string();
        let redacted_query = keys
            .into_iter()
            .map(|k| format!("{k}=[REDACTED]"))
            .collect::<Vec<_>>()
            .join("&");
        format!("{base}?{redacted_query}")
    }
}

/// Classify the Supabase service name from a request path (for OTel span
/// attributes).
pub fn classify_supabase_service(path: &str) -> &'static str {
    if path.starts_with("/rest/") {
        "postgrest"
    } else if path.starts_with("/auth/") {
        "auth"
    } else if path.starts_with("/storage/") {
        "storage"
    } else if path.starts_with("/functions/") {
        "functions"
    } else if path.starts_with("/graphql/") {
        "graphql"
    } else if path.starts_with("/realtime/") {
        "realtime"
    } else {
        "supabase"
    }
}

fn is_lower_hex(b: u8) -> bool {
    matches!(b, b'0'..=b'9' | b'a'..=b'f')
}

fn is_valid_hex_id(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len && s.bytes().all(is_lower_hex) && s.bytes().any(|b| b != b'0')
}

fn fill_nonzero_random(buf: &mut [u8]) {
    for _ in 0..8 {
        if getrandom::fill(buf).is_ok() && buf.iter().any(|&b| b != 0) {
            return;
        }
    }
    // Deterministic non-zero fallback if OS RNG somehow yielded all zeros.
    buf[buf.len() - 1] = 1;
}

fn encode_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// OpenTelemetry instrumentation (`otel` feature): client spans and
/// `http.client.request.duration` histograms.
#[cfg(feature = "otel")]
pub(crate) mod otel_impl {
    use std::time::Duration;

    use opentelemetry::metrics::Histogram;
    use opentelemetry::trace::{Span, SpanKind, Status, TraceContextExt, Tracer};
    use opentelemetry::{global, Context, KeyValue};

    use super::{classify_supabase_service, redact_url, TraceContext};

    /// Extract the active OpenTelemetry span's W3C trace context, if valid.
    pub(crate) fn current_otel_trace_context() -> Option<TraceContext> {
        let cx = Context::current();
        let span_ref = cx.span();
        let sc = span_ref.span_context();
        if !sc.is_valid() {
            return None;
        }
        let state = sc.trace_state().header();
        TraceContext::new(
            sc.trace_id().to_string(),
            sc.span_id().to_string(),
            sc.trace_flags().to_u8(),
            if state.is_empty() { None } else { Some(state) },
        )
    }

    /// Record a completed HTTP client span and `http.client.request.duration`
    /// histogram entry with Supabase attributes and redacted URLs.
    pub(crate) fn record_http_telemetry(
        method: &str,
        url: &url::Url,
        status: Option<u16>,
        error_msg: Option<&str>,
        trace_id: Option<&str>,
        elapsed: Duration,
    ) {
        let service = classify_supabase_service(url.path());
        let host = url.host_str().unwrap_or("").to_string();
        let redacted = redact_url(url);

        let tracer = global::tracer("supabase-client");
        let mut span = tracer
            .span_builder(format!("{method} {service}"))
            .with_kind(SpanKind::Client)
            .with_attributes(vec![
                KeyValue::new("http.request.method", method.to_string()),
                KeyValue::new("url.full", redacted),
                KeyValue::new("server.address", host.clone()),
                KeyValue::new("supabase.service", service),
            ])
            .start(&tracer);

        if let Some(tid) = trace_id {
            span.set_attribute(KeyValue::new("supabase.trace_id", tid.to_string()));
        }
        if let Some(code) = status {
            span.set_attribute(KeyValue::new("http.response.status_code", i64::from(code)));
            if code >= 500 {
                span.set_status(Status::error(format!("HTTP {code}")));
            }
        }
        if let Some(err) = error_msg {
            span.set_status(Status::error(err.to_string()));
        }
        span.end();

        let meter = global::meter("supabase-client");
        let histogram: Histogram<f64> = meter
            .f64_histogram("http.client.request.duration")
            .with_unit("s")
            .with_description("Duration of outbound Supabase HTTP client requests.")
            .build();

        let mut metric_attrs = vec![
            KeyValue::new("http.request.method", method.to_string()),
            KeyValue::new("server.address", host),
            KeyValue::new("supabase.service", service),
        ];
        if let Some(code) = status {
            metric_attrs.push(KeyValue::new("http.response.status_code", i64::from(code)));
        }
        histogram.record(elapsed.as_secs_f64(), &metric_attrs);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn traceparent_parse_format_and_validation() {
        let ctx = TraceContext::originate_unsampled();
        assert!(!ctx.is_sampled());
        let formatted = ctx.format_traceparent();
        assert_eq!(formatted.len(), TRACEPARENT_LEN);
        assert!(formatted.starts_with("00-"));
        assert!(formatted.ends_with("-00"));
        let parsed = TraceContext::parse_traceparent(&formatted).unwrap();
        assert_eq!(parsed, ctx);

        // Reject invalid cases per W3C spec
        assert!(TraceContext::parse_traceparent("").is_none());
        assert!(TraceContext::parse_traceparent(
            "01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
        )
        .is_none());
        assert!(TraceContext::parse_traceparent(
            "00-00000000000000000000000000000000-00f067aa0ba902b7-01"
        )
        .is_none());
        assert!(TraceContext::parse_traceparent(
            "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01"
        )
        .is_none());
        assert!(TraceContext::parse_traceparent(
            "00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01"
        )
        .is_none());
    }

    #[test]
    fn supabase_host_matching_and_url_redaction() {
        let sb = Url::parse("https://abc.supabase.co/rest/v1/users?apikey=secret&id=eq.1").unwrap();
        assert!(is_supabase_host(&sb, None));
        assert_eq!(
            redact_url(&sb),
            "https://abc.supabase.co/rest/v1/users?apikey=[REDACTED]&id=[REDACTED]"
        );

        let local = Url::parse("http://user:pass@127.0.0.1:54321/auth/v1/token#frag").unwrap();
        assert!(!is_supabase_host(&local, None));
        assert!(is_supabase_host(&local, Some("127.0.0.1")));
        assert_eq!(redact_url(&local), "http://127.0.0.1:54321/auth/v1/token");

        assert_eq!(classify_supabase_service("/rest/v1/cities"), "postgrest");
        assert_eq!(classify_supabase_service("/auth/v1/token"), "auth");
        assert_eq!(classify_supabase_service("/storage/v1/bucket"), "storage");
        assert_eq!(
            classify_supabase_service("/functions/v1/hello"),
            "functions"
        );
        assert_eq!(classify_supabase_service("/graphql/v1"), "graphql");
        assert_eq!(classify_supabase_service("/realtime/v1"), "realtime");
        assert_eq!(classify_supabase_service("/other"), "supabase");
    }

    #[tokio::test]
    async fn injects_active_context_or_originates_for_supabase_host() {
        let sb_url = Url::parse("https://demo.supabase.co/rest/v1/cities").unwrap();
        let other_url = Url::parse("https://example.com/api").unwrap();

        // No active context -> originates unsampled for Supabase host, skips unrelated host
        let mut h1 = HeaderMap::new();
        let tid = inject_trace_headers(&mut h1, &sb_url, TracePropagationConfig::default(), None);
        assert!(tid.is_some());
        let tp = h1.get(TRACEPARENT_HEADER).unwrap().to_str().unwrap();
        assert!(tp.ends_with("-00"));

        let mut h2 = HeaderMap::new();
        assert!(
            inject_trace_headers(&mut h2, &other_url, TracePropagationConfig::default(), None)
                .is_none()
        );
        assert!(h2.get(TRACEPARENT_HEADER).is_none());

        // Active task-local context -> propagates trace_id & tracestate to any host
        let parent = TraceContext::parse_traceparent(
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
        )
        .unwrap()
        .with_trace_state("vendor=1");

        with_trace_context(parent.clone(), async {
            let mut h3 = HeaderMap::new();
            let got_tid =
                inject_trace_headers(&mut h3, &other_url, TracePropagationConfig::default(), None)
                    .unwrap();
            assert_eq!(got_tid, parent.trace_id);
            let parsed = TraceContext::parse_traceparent(
                h3.get(TRACEPARENT_HEADER).unwrap().to_str().unwrap(),
            )
            .unwrap();
            assert_eq!(parsed.trace_id, parent.trace_id);
            assert_ne!(parsed.span_id, parent.span_id);
            assert!(parsed.is_sampled());
            assert_eq!(
                h3.get(TRACESTATE_HEADER).unwrap().to_str().unwrap(),
                "vendor=1"
            );
        })
        .await;
    }

    #[cfg(target_arch = "wasm32")]
    #[wasm_bindgen_test::wasm_bindgen_test]
    async fn wasm32_with_trace_context_propagates_nests_and_restores() {
        let outer = TraceContext::parse_traceparent(
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
        )
        .unwrap()
        .with_trace_state("outer=1");
        let inner = TraceContext::parse_traceparent(
            "00-11111111111111111111111111111111-2222222222222222-00",
        )
        .unwrap();

        assert!(current_trace_context().is_none());
        with_trace_context(outer.clone(), async {
            assert_eq!(current_trace_context().as_ref(), Some(&outer));
            with_trace_context(inner.clone(), async {
                assert_eq!(current_trace_context().as_ref(), Some(&inner));
            })
            .await;
            assert_eq!(current_trace_context().as_ref(), Some(&outer));
        })
        .await;
        assert!(current_trace_context().is_none());
    }

    #[cfg(not(target_arch = "wasm32"))]
    mod prop_tests {
        use super::*;
        use proptest::prelude::*;

        proptest! {
            #[test]
            fn parse_traceparent_never_panics_and_roundtrips_valid(s in "\\PC{0,128}") {
                if let Some(ctx) = TraceContext::parse_traceparent(&s) {
                    prop_assert_eq!(ctx.format_traceparent(), s);
                    prop_assert_eq!(ctx.trace_id.len(), 32);
                    prop_assert_eq!(ctx.span_id.len(), 16);
                    prop_assert!(ctx.trace_id.bytes().any(|b| b != b'0'));
                    prop_assert!(ctx.span_id.bytes().any(|b| b != b'0'));
                }
            }

            #[test]
            fn valid_hex_traceparent_always_parses(
                tid in "[0-9a-f]{32}",
                sid in "[0-9a-f]{16}",
                flags in any::<u8>(),
            ) {
                let raw = format!("00-{tid}-{sid}-{flags:02x}");
                let nonzero_t = tid.bytes().any(|b| b != b'0');
                let nonzero_s = sid.bytes().any(|b| b != b'0');
                let parsed = TraceContext::parse_traceparent(&raw);
                if nonzero_t && nonzero_s {
                    let ctx = parsed.expect("valid traceparent must parse");
                    prop_assert_eq!(ctx.format_traceparent(), raw);
                    prop_assert_eq!(ctx.is_sampled(), (flags & 0x01) != 0);
                } else {
                    prop_assert!(parsed.is_none());
                }
            }

            #[test]
            fn redact_url_never_leaks_secret_query_or_credentials(
                secret in "[A-Za-z0-9]{8,24}",
                key in "[a-z_]{1,12}",
            ) {
                let raw = format!("https://user:{secret}@demo.supabase.co/rest/v1/t?{key}={secret}#frag_{secret}");
                let url = Url::parse(&raw).unwrap();
                let redacted = redact_url(&url);
                prop_assert!(!redacted.contains(&secret), "leaked secret in {redacted}");
                let needle = format!("{key}=[REDACTED]");
                prop_assert!(redacted.contains(&needle));
            }
        }
    }
}
