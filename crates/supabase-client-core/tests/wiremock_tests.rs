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
