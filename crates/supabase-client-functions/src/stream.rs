//! Streamed responses and Server-Sent Events.

use std::collections::VecDeque;
use std::fmt;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use futures_util::Stream;
use reqwest::header::HeaderMap;
use serde::de::DeserializeOwned;

use crate::error::FunctionsError;

#[cfg(not(target_arch = "wasm32"))]
type ByteStream = Pin<Box<dyn Stream<Item = Result<Bytes, reqwest::Error>> + Send>>;
// reqwest's wasm body stream wraps JS values and is not `Send`.
#[cfg(target_arch = "wasm32")]
type ByteStream = Pin<Box<dyn Stream<Item = Result<Bytes, reqwest::Error>>>>;

/// A streamed Edge Function response from
/// [`FunctionsClient::invoke_stream`](crate::FunctionsClient::invoke_stream).
///
/// Implements [`Stream`] of body chunks. A transport failure mid-stream
/// yields [`FunctionsError::Http`] and ends the stream. The client's
/// response size limit does not apply; the caller decides how much to read.
///
/// `Debug` output lists header names only.
pub struct FunctionStream {
    status: u16,
    headers: HeaderMap,
    inner: ByteStream,
}

impl fmt::Debug for FunctionStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<&str> = self.headers.keys().map(|k| k.as_str()).collect();
        f.debug_struct("FunctionStream")
            .field("status", &self.status)
            .field("headers", &names)
            .finish_non_exhaustive()
    }
}

impl FunctionStream {
    pub(crate) fn new(response: reqwest::Response) -> Self {
        Self {
            status: response.status().as_u16(),
            headers: response.headers().clone(),
            inner: Box::pin(response.bytes_stream()),
        }
    }

    /// HTTP status code.
    pub fn status(&self) -> u16 {
        self.status
    }

    /// All response headers, including repeated ones.
    pub fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    /// The first value of a header (case-insensitive), if it is valid UTF-8.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }

    /// Get the Content-Type header value.
    pub fn content_type(&self) -> Option<&str> {
        self.header("content-type")
    }

    /// Parse the body as `text/event-stream` (Server-Sent Events).
    pub fn into_sse(self) -> SseStream {
        SseStream {
            inner: self,
            parser: SseParser::default(),
            pending: VecDeque::new(),
            pending_err: None,
            done: false,
        }
    }
}

impl Stream for FunctionStream {
    type Item = Result<Bytes, FunctionsError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.inner
            .as_mut()
            .poll_next(cx)
            .map(|item| item.map(|r| r.map_err(|e| FunctionsError::Http(e.without_url()))))
    }
}

/// One Server-Sent Event.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SseEvent {
    /// The `event:` field; `"message"` when the event has none.
    pub event: String,
    /// The `data:` lines joined with `\n`.
    pub data: String,
    /// The last event ID seen on the stream (`id:` persists across events).
    pub id: Option<String>,
    /// The `retry:` reconnection time in milliseconds, if this event set one.
    pub retry: Option<u64>,
}

impl SseEvent {
    /// Deserialize the event's data as JSON.
    pub fn json<T: DeserializeOwned>(&self) -> Result<T, FunctionsError> {
        serde_json::from_str(&self.data).map_err(FunctionsError::from)
    }
}

/// A stream of [`SseEvent`]s parsed from a `text/event-stream` response,
/// from [`FunctionStream::into_sse`] or
/// [`FunctionsClient::invoke_sse`](crate::FunctionsClient::invoke_sse).
///
/// Follows the WHATWG parsing rules: comments are skipped, events without
/// data are not dispatched, and an event not terminated by a blank line
/// before the stream ends is dropped.
///
/// A single line, or the data of a single event, larger than
/// [`MAX_SSE_BUFFER_BYTES`] (1 MiB) fails the stream with
/// [`FunctionsError::ResponseTooLarge`], so a server that never sends a line
/// break or a blank line cannot make the client buffer without bound.
#[derive(Debug)]
pub struct SseStream {
    inner: FunctionStream,
    parser: SseParser,
    pending: VecDeque<SseEvent>,
    pending_err: Option<FunctionsError>,
    done: bool,
}

impl SseStream {
    /// HTTP status code.
    pub fn status(&self) -> u16 {
        self.inner.status()
    }

    /// All response headers, including repeated ones.
    pub fn headers(&self) -> &HeaderMap {
        self.inner.headers()
    }
}

impl Stream for SseStream {
    type Item = Result<SseEvent, FunctionsError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = &mut *self;
        loop {
            if let Some(event) = this.pending.pop_front() {
                return Poll::Ready(Some(Ok(event)));
            }
            if let Some(err) = this.pending_err.take() {
                return Poll::Ready(Some(Err(err)));
            }
            if this.done {
                return Poll::Ready(None);
            }
            match Pin::new(&mut this.inner).poll_next(cx) {
                Poll::Ready(Some(Ok(chunk))) => {
                    if let Err(e) = this.parser.feed(&chunk, &mut this.pending) {
                        this.done = true;
                        this.parser = SseParser::default();
                        this.pending_err = Some(e);
                    }
                }
                Poll::Ready(Some(Err(e))) => {
                    this.done = true;
                    return Poll::Ready(Some(Err(e)));
                }
                Poll::Ready(None) => this.done = true,
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

/// Largest line, and largest `data` of one event, an [`SseStream`] buffers.
pub const MAX_SSE_BUFFER_BYTES: usize = 1024 * 1024;

fn sse_too_large() -> FunctionsError {
    FunctionsError::ResponseTooLarge {
        limit: MAX_SSE_BUFFER_BYTES as u64,
    }
}

/// Incremental `text/event-stream` parser.
#[derive(Debug, Default)]
struct SseParser {
    /// Bytes of the current, incomplete line.
    line: Vec<u8>,
    /// The previous chunk ended in `\r`; skip a leading `\n`.
    skip_lf: bool,
    /// Whether the leading BOM check has been done.
    started: bool,
    event: Option<String>,
    data: String,
    has_data: bool,
    last_id: Option<String>,
    retry: Option<u64>,
}

impl SseParser {
    fn feed(
        &mut self,
        mut chunk: &[u8],
        out: &mut VecDeque<SseEvent>,
    ) -> Result<(), FunctionsError> {
        if !self.started {
            // Strip a UTF-8 BOM once the first three bytes are available,
            // without double-copying large first chunks.
            if self.line.is_empty() {
                if chunk.len() < 3 && b"\xEF\xBB\xBF".starts_with(chunk) {
                    self.line.extend_from_slice(chunk);
                    return Ok(());
                }
                self.started = true;
                if let Some(rest) = chunk.strip_prefix(b"\xEF\xBB\xBF") {
                    chunk = rest;
                }
            } else {
                let need = 3 - self.line.len();
                let take = need.min(chunk.len());
                self.line.extend_from_slice(&chunk[..take]);
                let rest = &chunk[take..];
                if self.line.len() < 3 && b"\xEF\xBB\xBF".starts_with(&self.line) {
                    return Ok(());
                }
                self.started = true;
                let prefix = std::mem::take(&mut self.line);
                if prefix != b"\xEF\xBB\xBF" {
                    self.feed(&prefix, out)?;
                }
                return self.feed(rest, out);
            }
        }
        if self.skip_lf {
            self.skip_lf = false;
            if let Some(rest) = chunk.strip_prefix(b"\n") {
                chunk = rest;
            }
        }
        while let Some(pos) = chunk.iter().position(|&b| b == b'\n' || b == b'\r') {
            self.push_line(&chunk[..pos])?;
            let line = std::mem::take(&mut self.line);
            self.process_line(&line, out)?;
            let is_cr = chunk[pos] == b'\r';
            chunk = &chunk[pos + 1..];
            if is_cr {
                if chunk.is_empty() {
                    self.skip_lf = true;
                } else if chunk[0] == b'\n' {
                    chunk = &chunk[1..];
                }
            }
        }
        self.push_line(chunk)
    }

    /// Append to the current line, failing once it exceeds the limit.
    fn push_line(&mut self, bytes: &[u8]) -> Result<(), FunctionsError> {
        if self.line.len().saturating_add(bytes.len()) > MAX_SSE_BUFFER_BYTES {
            return Err(sse_too_large());
        }
        self.line.extend_from_slice(bytes);
        Ok(())
    }

    fn process_line(
        &mut self,
        line: &[u8],
        out: &mut VecDeque<SseEvent>,
    ) -> Result<(), FunctionsError> {
        if line.is_empty() {
            self.dispatch(out);
            return Ok(());
        }
        if line[0] == b':' {
            return Ok(());
        }
        let line = String::from_utf8_lossy(line);
        let (field, value) = match line.find(':') {
            Some(i) => {
                let v = &line[i + 1..];
                (&line[..i], v.strip_prefix(' ').unwrap_or(v))
            }
            None => (&line[..], ""),
        };
        match field {
            "event" => self.event = Some(value.to_string()),
            "data" => {
                if self
                    .data
                    .len()
                    .saturating_add(value.len())
                    .saturating_add(usize::from(self.has_data))
                    > MAX_SSE_BUFFER_BYTES
                {
                    return Err(sse_too_large());
                }
                if self.has_data {
                    self.data.push('\n');
                }
                self.data.push_str(value);
                self.has_data = true;
            }
            "id" if !value.contains('\0') => self.last_id = Some(value.to_string()),
            "retry" if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) => {
                self.retry = value.parse().ok();
            }
            _ => {}
        }
        Ok(())
    }

    fn dispatch(&mut self, out: &mut VecDeque<SseEvent>) {
        let event = self.event.take();
        let retry = self.retry.take();
        if !self.has_data {
            self.data.clear();
            return;
        }
        self.has_data = false;
        out.push_back(SseEvent {
            event: event
                .filter(|e| !e.is_empty())
                .unwrap_or_else(|| "message".to_string()),
            data: std::mem::take(&mut self.data),
            id: self.last_id.clone(),
            retry,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_chunks(chunks: &[&[u8]]) -> Vec<SseEvent> {
        let mut p = SseParser::default();
        let mut out = VecDeque::new();
        for c in chunks {
            p.feed(c, &mut out).unwrap();
        }
        out.into_iter().collect()
    }

    fn ev(event: &str, data: &str, id: Option<&str>) -> SseEvent {
        SseEvent {
            event: event.into(),
            data: data.into(),
            id: id.map(Into::into),
            retry: None,
        }
    }

    #[test]
    fn sse_basic_and_multiline() {
        let events = parse_chunks(&[b"data: hello\n\nevent: update\ndata: a\ndata: b\nid: 7\n\n"]);
        assert_eq!(
            events,
            vec![
                ev("message", "hello", None),
                ev("update", "a\nb", Some("7"))
            ]
        );
    }

    #[test]
    fn sse_split_across_chunks_and_crlf() {
        let events = parse_chunks(&[b"\xEF\xBB", b"\xBFda", b"ta: x\r", b"\n\r", b"\ndata:y\r\r"]);
        assert_eq!(
            events,
            vec![ev("message", "x", None), ev("message", "y", None)]
        );
    }

    #[test]
    fn sse_comments_empty_and_unterminated() {
        let events = parse_chunks(&[b": keepalive\n\nevent: x\n\nretry: 1500\ndata\n\ndata: tail"]);
        assert_eq!(
            events,
            vec![SseEvent {
                event: "message".into(),
                data: "".into(),
                id: None,
                retry: Some(1500),
            }]
        );
    }

    #[test]
    fn sse_line_longer_than_the_limit_fails() {
        let mut p = SseParser::default();
        let mut out = VecDeque::new();
        p.feed(b"data: ", &mut out).unwrap();
        let chunk = vec![b'x'; 64 * 1024];
        let mut fed = 6;
        let err = loop {
            match p.feed(&chunk, &mut out) {
                Ok(()) => fed += chunk.len(),
                Err(e) => break e,
            }
            assert!(fed <= MAX_SSE_BUFFER_BYTES, "no error after {fed} bytes");
        };
        assert!(matches!(
            err,
            FunctionsError::ResponseTooLarge { limit } if limit == MAX_SSE_BUFFER_BYTES as u64
        ));
        assert!(out.is_empty());
    }

    #[test]
    fn sse_event_data_larger_than_the_limit_fails() {
        // Many short data lines without the blank line that ends the event.
        let mut p = SseParser::default();
        let mut out = VecDeque::new();
        let line = format!("data: {}\n", "y".repeat(1000));
        let chunk = line.repeat(64);
        let mut result = Ok(());
        for _ in 0..(MAX_SSE_BUFFER_BYTES / chunk.len() + 2) {
            result = p.feed(chunk.as_bytes(), &mut out);
            if result.is_err() {
                break;
            }
        }
        assert!(matches!(
            result,
            Err(FunctionsError::ResponseTooLarge { .. })
        ));
        assert!(out.is_empty());

        // Just under the limit is fine.
        let events = parse_chunks(&[
            format!("data: {}\n\n", "z".repeat(MAX_SSE_BUFFER_BYTES - 6)).as_bytes(),
        ]);
        assert_eq!(events[0].data.len(), MAX_SSE_BUFFER_BYTES - 6);
    }

    #[test]
    fn sse_id_persists() {
        let events = parse_chunks(&[b"id: 1\ndata: a\n\ndata: b\n\n"]);
        assert_eq!(events[1].id.as_deref(), Some("1"));
        let v: serde_json::Value = ev("m", r#"{"n":1}"#, None).json().unwrap();
        assert_eq!(v["n"], 1);
    }

    #[test]
    fn sse_bom_split_crlf_comments_retry_and_nul_id_edge_cases() {
        // UTF-8 BOM split across 2 chunks + CRLF split across chunks + comments + retry + NUL id
        let events = parse_chunks(&[
            b"\xEF\xBB",
            b"\xBF: keepalive comment\r",
            b"\nevent: custom\r\nid: bad\0id\r\nretry: notanumber\r\nretry: 1500\r\ndata: line1\r",
            b"\ndata: line2\r\n\r\n",
            b"data\n\n",
        ]);
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].event, "custom");
        assert_eq!(events[0].data, "line1\nline2");
        assert_eq!(events[0].id, None);
        assert_eq!(events[0].retry, Some(1500));
        assert_eq!(events[1].data, "");
    }
}
