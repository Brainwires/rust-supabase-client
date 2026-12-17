//! Offline wiremock integration tests for W3C Trace Context propagation,
//! unsampled origination on project/Supabase hosts, and OpenTelemetry spans/metrics.

use supabase_client_core::{
    with_trace_context, SupabaseClient, TraceContext, TracePropagationConfig,
};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[tokio::test]
async fn originates_unsampled_traceparent_and_propagates_active_context() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/rest/v1/health"))
        .respond_with(ResponseTemplate::new(200))
        .expect(3)
        .mount(&server)
        .await;

    let client = SupabaseClient::builder(server.uri(), "anon-key")
        .build()
        .unwrap();

    // 1. Without an active trace context, originates an unsampled W3C traceparent
    //    for the configured Supabase project host.
    let resp = client
        .http()
        .get(format!("{}/rest/v1/health", server.uri()))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);

    // 2. With an active W3C trace context, propagates trace_id + tracestate with a new child span_id.
    let parent =
        TraceContext::parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
            .unwrap()
            .with_trace_state("app=rust");

    with_trace_context(parent.clone(), async {
        let resp = client
            .http()
            .get(format!("{}/rest/v1/health", server.uri()))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
    })
    .await;

    // 3. Disabled trace propagation sends no traceparent header.
    let quiet = SupabaseClient::builder(server.uri(), "anon-key")
        .disable_trace_propagation()
        .build()
        .unwrap();
    assert_eq!(
        quiet.http().trace_config(),
        TracePropagationConfig::disabled()
    );
    let resp = quiet
        .http()
        .get(format!("{}/rest/v1/health", server.uri()))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);

    let reqs = server.received_requests().await.unwrap();
    let tp0 = reqs[0]
        .headers
        .get("traceparent")
        .expect("originated traceparent expected")
        .to_str()
        .unwrap();
    let parsed0 = TraceContext::parse_traceparent(tp0).unwrap();
    assert!(!parsed0.is_sampled());

    let tp1 = reqs[1]
        .headers
        .get("traceparent")
        .expect("propagated traceparent expected")
        .to_str()
        .unwrap();
    let parsed1 = TraceContext::parse_traceparent(tp1).unwrap();
    assert_eq!(parsed1.trace_id, parent.trace_id);
    assert_ne!(parsed1.span_id, parent.span_id);
    assert!(parsed1.is_sampled());
    assert_eq!(
        reqs[1].headers.get("tracestate").unwrap().to_str().unwrap(),
        "app=rust"
    );

    assert!(reqs[2].headers.get("traceparent").is_none());
}

#[cfg(feature = "otel")]
#[tokio::test]
async fn otel_emits_client_spans_redacted_urls_histograms_and_propagates_parent_span() {
    use opentelemetry::global;
    use opentelemetry::trace::{
        FutureExt, Span, SpanKind, Status, TraceContextExt, Tracer, TracerProvider,
    };
    use opentelemetry_sdk::metrics::data::Histogram;
    use opentelemetry_sdk::metrics::{InMemoryMetricExporter, PeriodicReader, SdkMeterProvider};
    use opentelemetry_sdk::trace::{InMemorySpanExporter, SdkTracerProvider};

    let span_exporter = InMemorySpanExporter::default();
    let tracer_provider = SdkTracerProvider::builder()
        .with_simple_exporter(span_exporter.clone())
        .build();
    global::set_tracer_provider(tracer_provider.clone());

    let metric_exporter = InMemoryMetricExporter::default();
    let meter_provider = SdkMeterProvider::builder()
        .with_reader(PeriodicReader::builder(metric_exporter.clone()).build())
        .build();
    global::set_meter_provider(meter_provider.clone());

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/rest/v1/otel_test"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/auth/v1/otel_token"))
        .respond_with(ResponseTemplate::new(500))
        .expect(1)
        .mount(&server)
        .await;

    let client = SupabaseClient::builder(server.uri(), "anon-key")
        .build()
        .unwrap();

    // 1. Active OTel parent span propagates into outbound `traceparent` + redacts query string.
    let parent_tracer = tracer_provider.tracer("test-caller");
    let parent_span = parent_tracer.start("parent-op");
    let parent_trace_id = parent_span.span_context().trace_id().to_string();
    let parent_cx = opentelemetry::Context::current_with_span(parent_span);

    let resp_ok = client
        .http()
        .get(format!(
            "{}/rest/v1/otel_test?apikey=supersecret&token=xyz",
            server.uri()
        ))
        .send()
        .with_context(parent_cx)
        .await
        .unwrap();
    assert_eq!(resp_ok.status().as_u16(), 200);

    // 2. 500 response sets OTel span Status::Error and classifies service as `auth`.
    let resp_err = client
        .http()
        .post(format!("{}/auth/v1/otel_token", server.uri()))
        .send()
        .await
        .unwrap();
    assert_eq!(resp_err.status().as_u16(), 500);

    // Flush exporters.
    tracer_provider.force_flush().unwrap();
    meter_provider.force_flush().unwrap();

    // Verify outbound traceparent carried parent OTel span's trace_id.
    let reqs = server.received_requests().await.unwrap();
    let tp_hdr = reqs[0]
        .headers
        .get("traceparent")
        .expect("traceparent from OTel parent span")
        .to_str()
        .unwrap();
    let parsed_tp = TraceContext::parse_traceparent(tp_hdr).unwrap();
    assert_eq!(parsed_tp.trace_id, parent_trace_id);

    // Verify exported spans (filter by our unique test paths to ignore parallel tests).
    let spans = span_exporter.get_finished_spans().unwrap();
    let rest_span = spans
        .iter()
        .find(|s| {
            s.name == "GET postgrest"
                && s.attributes.iter().any(|kv| {
                    kv.key.as_str() == "url.full"
                        && kv.value.as_str().contains("/rest/v1/otel_test")
                })
        })
        .expect("expected 'GET postgrest' CLIENT span for /rest/v1/otel_test");
    assert_eq!(rest_span.span_kind, SpanKind::Client);
    assert_eq!(rest_span.status, Status::Unset);
    let rest_attr = |k: &str| {
        rest_span
            .attributes
            .iter()
            .find(|kv| kv.key.as_str() == k)
            .map(|kv| kv.value.as_str().into_owned())
    };
    assert_eq!(rest_attr("http.request.method").as_deref(), Some("GET"));
    assert_eq!(rest_attr("supabase.service").as_deref(), Some("postgrest"));
    assert_eq!(
        rest_attr("http.response.status_code").as_deref(),
        Some("200")
    );
    assert_eq!(
        rest_attr("supabase.trace_id").as_deref(),
        Some(parent_trace_id.as_str())
    );
    let url_full = rest_attr("url.full").expect("url.full attribute");
    assert!(
        !url_full.contains("supersecret")
            && !url_full.contains("xyz")
            && url_full.contains("apikey=[REDACTED]"),
        "query params must be redacted in url.full, got: {url_full}"
    );

    let auth_span = spans
        .iter()
        .find(|s| s.name == "POST auth")
        .expect("expected 'POST auth' CLIENT span");
    assert_eq!(auth_span.span_kind, SpanKind::Client);
    assert!(
        matches!(auth_span.status, Status::Error { .. }),
        "5xx must set span error status, got {:?}",
        auth_span.status
    );
    assert!(auth_span
        .attributes
        .iter()
        .any(|kv| kv.key.as_str() == "supabase.service" && kv.value.as_str() == "auth"));
    assert!(auth_span
        .attributes
        .iter()
        .any(|kv| kv.key.as_str() == "http.response.status_code" && kv.value.as_str() == "500"));

    // Verify `http.client.request.duration` histogram recorded both requests.
    let finished_metrics = metric_exporter.get_finished_metrics().unwrap();
    let mut histogram_points = 0usize;
    for rm in &finished_metrics {
        for sm in &rm.scope_metrics {
            for metric in &sm.metrics {
                if metric.name == "http.client.request.duration" {
                    assert_eq!(metric.unit, "s");
                    if let Some(hist) = metric.data.as_any().downcast_ref::<Histogram<f64>>() {
                        histogram_points += hist.data_points.len();
                    }
                }
            }
        }
    }
    assert!(
        histogram_points >= 2,
        "expected >= 2 histogram data points for http.client.request.duration, got {histogram_points}"
    );
}
