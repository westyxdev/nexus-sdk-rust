//! SSE live updates.
//!
//! One `tokio` task per client holds `GET /v1/stream` open and triggers a sync
//! on every change event. The task holds a `Weak<Inner>`, so it never keeps a
//! dropped client alive, letting `Drop` clean up materialised file-type
//! secrets.

use std::sync::Arc;
use std::sync::Weak;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::client::{BILLING_BACKOFF, ENVIRONMENT_HOLD, Inner, SyncTrigger, TERMINAL_BACKOFF};
use crate::errors::NexusError;
use crate::http::{Endpoint, STREAM_IDLE_TIMEOUT, map_status, parse_retry_after, read_error_body};

const BACKOFF_MIN: Duration = Duration::from_secs(1);
const BACKOFF_MAX: Duration = Duration::from_secs(30);

/// Consecutive transport errors before falling back to TTL polling.
const STREAM_MAX_ERRORS: u32 = 3;

/// A connection that stayed up this long restarts the error budget however it
/// ended; one that ends sooner counts as an error, so a flapping endpoint backs off.
const STREAM_STABLE: Duration = Duration::from_secs(30);

/// Largest single SSE line the SDK will buffer. The stream is long-lived and
/// unbounded by nature; a line that never ends is a broken peer, not a large
/// event.
const MAX_LINE: usize = 64 * 1024;

/// Handle to a running SSE task.
///
/// Dropping it leaves the stream running - it stops when the last client clone
/// is dropped or [`crate::NexusClient::close`] is called. Use [`Self::abort`]
/// to stop just the stream.
#[derive(Debug, Clone)]
pub struct StreamHandle {
    abort: Option<tokio::task::AbortHandle>,
    connected: Arc<AtomicBool>,
}

impl StreamHandle {
    /// Stop the SSE task. The client keeps working in TTL-polling mode.
    pub fn abort(&self) {
        if let Some(handle) = &self.abort {
            handle.abort();
        }
    }

    /// True when this handle refers to a task this call actually started.
    /// A second `run_stream()` returns a handle for which this is false.
    #[must_use]
    pub fn is_owner(&self) -> bool {
        self.abort.is_some()
    }

    /// True while the client's SSE live-update stream has an active connection (after a successful 2xx response).
    #[must_use]
    pub fn is_connected(&self) -> bool {
        self.connected.load(Ordering::Acquire)
    }
}

/// Marks the stream connected while held and clears the flag on every exit
/// path (disconnect, error, task abort, or panic).
struct StreamConnectedGuard(Arc<AtomicBool>);

impl StreamConnectedGuard {
    fn enter(flag: Arc<AtomicBool>) -> Self {
        flag.store(true, Ordering::Release);
        Self(flag)
    }
}

impl Drop for StreamConnectedGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// Resets `stream_started` when the SSE task exits (whether aborted, stopped
/// on `423 ServiceLocked`, or closed) so `run_stream()` can restart later.
struct StreamStartedGuard(Weak<Inner>);

impl Drop for StreamStartedGuard {
    fn drop(&mut self) {
        if let Some(inner) = self.0.upgrade() {
            inner.clear_stream_started();
        }
    }
}

enum ConnectOutcome {
    /// Stream ended normally (server closed connection or client closed).
    Closed,
    /// Stop the stream immediately (`423 ServiceLocked`).
    ServiceLocked,
    /// Sleep for the given duration after dropping `Arc<Inner>`, without
    /// counting a disconnect strike (quarantine, `Retry-After`, cooperative hold).
    Wait(Duration),
    /// Transport or protocol error; subject to backoff / fallback budget.
    Error(NexusError),
}

/// Start the SSE task. Idempotent: the second call does not open a second
/// connection.
pub(crate) fn start(inner: &Arc<Inner>) -> StreamHandle {
    let connected = inner.stream_connected_flag();
    if inner.is_closed() {
        tracing::warn!("run_stream() called on a closed client; ignoring");
        return StreamHandle {
            abort: None,
            connected,
        };
    }
    if !inner.mark_stream_started() {
        tracing::debug!("run_stream() called again; the stream is already running");
        return StreamHandle {
            abort: None,
            connected,
        };
    }

    let weak = Arc::downgrade(inner);
    // Construct the guard BEFORE spawning so even an immediate `abort()` before
    // the task's first poll still drops the guard and clears `stream_started`.
    let started_guard = StreamStartedGuard(weak.clone());
    let task = inner.runtime().spawn(async move {
        let _guard = started_guard;
        run(weak).await;
    });
    let handle = StreamHandle {
        abort: Some(task.abort_handle()),
        connected,
    };
    inner.register_task(task);
    handle
}

async fn run(weak: Weak<Inner>) {
    let mut budget = Budget::default();

    loop {
        let Some(inner) = Weak::upgrade(&weak) else {
            return; // the last client was dropped
        };
        if inner.is_closed() {
            return;
        }
        let schedule = inner.cooldown.clone();

        let mut connected_at = None;
        let outcome = connect_once(&inner, &mut connected_at).await;
        // Drop the strong reference BEFORE sleeping or returning, so a client
        // dropped during any wait is released immediately.
        drop(inner);

        let delay = match outcome {
            ConnectOutcome::ServiceLocked => return,
            ConnectOutcome::Wait(d) => d,
            ConnectOutcome::Closed => {
                let uptime = connected_at.map(|at: Instant| at.elapsed());
                budget.after(&Ok(()), uptime, &schedule)
            }
            ConnectOutcome::Error(err) => {
                let uptime = connected_at.map(|at: Instant| at.elapsed());
                budget.after(&Err(err), uptime, &schedule)
            }
        };
        tokio::time::sleep(delay).await;
    }
}

/// The reconnect state: consecutive errors, the backoff step, the cooldown step.
#[derive(Debug)]
struct Budget {
    consecutive_errors: u32,
    backoff: Duration,
    polling_attempts: usize,
}

impl Default for Budget {
    fn default() -> Self {
        Budget {
            consecutive_errors: 0,
            backoff: BACKOFF_MIN,
            polling_attempts: 0,
        }
    }
}

impl Budget {
    /// The wait before the next connection, given how the last one ended and
    /// how long it had been up (`None` when it never connected).
    fn after(
        &mut self,
        outcome: &Result<(), NexusError>,
        uptime: Option<Duration>,
        schedule: &[Duration],
    ) -> Duration {
        if let Err(NexusError::EnvironmentDisabled { .. }) = outcome {
            // Retrying sooner cannot succeed, and it is not the stream's fault.
            return ENVIRONMENT_HOLD;
        }
        if uptime.is_some_and(|up| up >= STREAM_STABLE) {
            *self = Budget::default();
            if let Err(err) = outcome {
                tracing::debug!(error = %err, "SSE stream ended after a stable connection; reconnecting");
            }
            return BACKOFF_MIN;
        }

        self.consecutive_errors += 1;
        match outcome {
            Err(err) => tracing::warn!(
                error = %err,
                consecutive_errors = self.consecutive_errors,
                "SSE stream disconnected"
            ),
            Ok(()) => tracing::warn!(
                consecutive_errors = self.consecutive_errors,
                "SSE stream ended within {}s of connecting",
                STREAM_STABLE.as_secs()
            ),
        }
        if self.consecutive_errors >= STREAM_MAX_ERRORS {
            let delay = schedule_at(schedule, self.polling_attempts);
            self.polling_attempts += 1;
            self.consecutive_errors = 0;
            self.backoff = BACKOFF_MIN;
            tracing::warn!(
                retry_in_secs = delay.as_secs(),
                "falling back to TTL polling after repeated SSE failures"
            );
            delay
        } else {
            let delay = self.backoff;
            self.backoff = std::cmp::min(self.backoff * 2, BACKOFF_MAX);
            delay
        }
    }
}

fn schedule_at(schedule: &[Duration], attempt: usize) -> Duration {
    match schedule.len() {
        0 => BACKOFF_MAX,
        len => schedule[attempt.min(len - 1)],
    }
}

/// One connection: connect, consume events until the server closes or the
/// connection goes idle.
async fn connect_once(inner: &Arc<Inner>, connected_at: &mut Option<Instant>) -> ConnectOutcome {
    let mut resp = match open_stream(inner).await {
        Ok(r) => r,
        Err(outcome) => return outcome,
    };

    if inner.is_closed() {
        return ConnectOutcome::Closed;
    }
    *connected_at = Some(Instant::now());
    let _connected_guard = StreamConnectedGuard::enter(inner.stream_connected_flag());
    tracing::info!("SSE stream connected");

    consume_stream(inner, &mut resp).await
}

async fn open_stream(inner: &Arc<Inner>) -> Result<reqwest::Response, ConnectOutcome> {
    let mut resp = send_stream_request(inner)
        .await
        .map_err(|err| classify_connect_error(inner, err))?;

    if resp.status() == reqwest::StatusCode::UNAUTHORIZED && inner.wif.is_some() {
        tracing::debug!("SSE 401 with WIF enabled; forcing a session refresh and retrying once");
        inner.clear_session();
        inner
            .refresh_session(true)
            .await
            .map_err(|err| classify_connect_error(inner, err))?;
        resp = send_stream_request(inner)
            .await
            .map_err(|err| classify_connect_error(inner, err))?;
    }

    let status = resp.status();
    if !status.is_success() {
        return Err(on_error_status(inner, &mut resp, status).await);
    }
    Ok(resp)
}

async fn consume_stream(inner: &Arc<Inner>, resp: &mut reqwest::Response) -> ConnectOutcome {
    let mut parser = SseParser::new();

    loop {
        // Idle deadline: no bytes at all - not even a keepalive comment - for
        // this long means the connection is dead however healthy the socket
        // looks. It resets on every byte received.
        let chunk = match tokio::time::timeout(STREAM_IDLE_TIMEOUT, resp.chunk()).await {
            Err(_elapsed) => {
                return ConnectOutcome::Error(NexusError::SyncFailed(format!(
                    "stream: no data for {}s, assuming the connection is dead",
                    STREAM_IDLE_TIMEOUT.as_secs_f32()
                )));
            }
            Ok(Err(err)) => return ConnectOutcome::Error(NexusError::transport(err)),
            Ok(Ok(None)) => return ConnectOutcome::Closed,
            Ok(Ok(Some(chunk))) => chunk,
        };

        let events = match parser.feed(&chunk) {
            Ok(events) => events,
            Err(err) => return ConnectOutcome::Error(err),
        };
        if let Some(outcome) = dispatch_events(inner, &events).await {
            return outcome;
        }
        if inner.is_closed() {
            return ConnectOutcome::Closed;
        }
    }
}

async fn dispatch_events(inner: &Arc<Inner>, events: &[String]) -> Option<ConnectOutcome> {
    for event_type in events {
        if let Err(NexusError::ServiceLocked { operation }) =
            dispatch(inner, event_type.as_str()).await
        {
            inner.note_service_locked(operation);
            return Some(ConnectOutcome::ServiceLocked);
        }
    }
    None
}

async fn send_stream_request(inner: &Arc<Inner>) -> Result<reqwest::Response, NexusError> {
    let request = inner
        .stream_http
        .get(&inner.stream_url)
        .header(reqwest::header::ACCEPT, "text/event-stream");
    let request = inner.apply_auth(request).await?;
    request.send().await.map_err(NexusError::transport)
}

fn classify_connect_error(inner: &Arc<Inner>, err: NexusError) -> ConnectOutcome {
    // `apply_auth` / `refresh_session` already called `record_error_state` for
    // token-exchange responses, so inspect without duplicating state/log updates.
    let cause = match &err {
        NexusError::SessionExpired { source } => source.as_ref(),
        other => other,
    };
    match cause {
        NexusError::ServiceLocked { .. } => ConnectOutcome::ServiceLocked,
        NexusError::EnvironmentDisabled { .. } => ConnectOutcome::Wait(ENVIRONMENT_HOLD),
        NexusError::Billing => ConnectOutcome::Wait(BILLING_BACKOFF),
        NexusError::Quarantined { .. } => {
            ConnectOutcome::Wait(inner.quarantine_remaining().min(Duration::from_secs(600)))
        }
        NexusError::Unauthorized
        | NexusError::NotFound
        | NexusError::Forbidden { .. }
        | NexusError::Api { status: 410, .. } => {
            tracing::warn!(
                error = %err,
                retry_in_secs = TERMINAL_BACKOFF.as_secs(),
                "SSE auth/connect refused with terminal status; backing off"
            );
            ConnectOutcome::Wait(TERMINAL_BACKOFF)
        }
        _ => ConnectOutcome::Error(err),
    }
}

/// Map a non-success stream response. Returns a `ConnectOutcome::Wait` for
/// cooperative holds/quarantines so `run()` drops `Arc<Inner>` before sleeping.
async fn on_error_status(
    inner: &Arc<Inner>,
    resp: &mut reqwest::Response,
    status: reqwest::StatusCode,
) -> ConnectOutcome {
    let retry_after = parse_retry_after(resp.headers());
    let body = read_error_body(resp).await;
    let Some(err) = map_status(Endpoint::Stream, status, &body) else {
        return ConnectOutcome::Error(NexusError::Api {
            operation: Endpoint::Stream.label(),
            status: status.as_u16(),
            code: None,
        });
    };
    inner.record_error_state(Endpoint::Stream, &err, retry_after);
    match err {
        NexusError::ServiceLocked { .. } => ConnectOutcome::ServiceLocked,
        NexusError::EnvironmentDisabled { .. } => ConnectOutcome::Wait(ENVIRONMENT_HOLD),
        NexusError::Billing => ConnectOutcome::Wait(BILLING_BACKOFF),
        NexusError::Quarantined { .. } => {
            ConnectOutcome::Wait(inner.quarantine_remaining().min(Duration::from_secs(600)))
        }
        NexusError::RateLimited => {
            if let Some(delay) = retry_after {
                ConnectOutcome::Wait(delay)
            } else {
                ConnectOutcome::Error(err)
            }
        }
        NexusError::Unauthorized
        | NexusError::NotFound
        | NexusError::Forbidden { .. }
        | NexusError::Api { status: 410, .. } => {
            tracing::warn!(
                error = %err,
                retry_in_secs = TERMINAL_BACKOFF.as_secs(),
                "SSE stream refused with terminal status; backing off"
            );
            ConnectOutcome::Wait(TERMINAL_BACKOFF)
        }
        other => ConnectOutcome::Error(other),
    }
}

/// Incremental WHATWG SSE line/event parser.
///
/// Enforces `MAX_LINE` before buffering beyond the limit, supports `\r\n`,
/// `\n`, and bare `\r` line endings, and dispatches each event strictly on the
/// blank-line event boundary (so `data:` before `event:` and multi-line `data:`
/// blocks work per spec).
struct SseParser {
    line_buf: Vec<u8>,
    saw_cr: bool,
    event_type: String,
    has_data: bool,
}

impl SseParser {
    fn new() -> Self {
        SseParser {
            line_buf: Vec::with_capacity(256),
            saw_cr: false,
            event_type: String::new(),
            has_data: false,
        }
    }

    fn feed(&mut self, chunk: &[u8]) -> Result<Vec<String>, NexusError> {
        let mut events = Vec::new();
        for &b in chunk {
            self.feed_byte(b, &mut events)?;
        }
        Ok(events)
    }

    fn feed_byte(&mut self, b: u8, events: &mut Vec<String>) -> Result<(), NexusError> {
        if self.saw_cr {
            self.saw_cr = false;
            if b == b'\n' {
                return Ok(()); // second byte of \r\n
            }
        }
        if b == b'\n' || b == b'\r' {
            self.saw_cr = b == b'\r';
            if let Some(ev) = self.finish_line() {
                events.push(ev);
            }
            return Ok(());
        }
        if self.line_buf.len() >= MAX_LINE {
            return Err(NexusError::SyncFailed(format!(
                "stream: a single line exceeded {MAX_LINE} bytes"
            )));
        }
        self.line_buf.push(b);
        Ok(())
    }

    fn finish_line(&mut self) -> Option<String> {
        let line = String::from_utf8_lossy(&self.line_buf);
        let result = if line.is_empty() {
            let dispatched = if self.has_data {
                let ev = std::mem::take(&mut self.event_type);
                if ev.is_empty() {
                    Some("message".to_string())
                } else {
                    Some(ev)
                }
            } else {
                self.event_type.clear();
                None
            };
            self.has_data = false;
            dispatched
        } else {
            if let Some(rest) = line.strip_prefix("event:") {
                self.event_type = rest.strip_prefix(' ').unwrap_or(rest).trim().to_string();
            } else if line.starts_with("data:") {
                self.has_data = true;
            }
            None
        };
        self.line_buf.clear();
        result
    }
}

async fn dispatch(inner: &Arc<Inner>, event_type: &str) -> Result<(), NexusError> {
    match event_type {
        "resync" | "config.created" | "config.updated" | "config.deleted" | "flag.created"
        | "flag.updated" | "flag.toggled" | "flag.deleted" | "secret.created"
        | "secret.updated" | "secret.deleted" => {
            if let Err(err) = inner.sync(SyncTrigger::Event).await {
                if matches!(err, NexusError::ServiceLocked { .. }) {
                    return Err(err);
                }
                tracing::warn!(error = %err, event = event_type, "sync triggered by an SSE event failed");
            }
        }
        "auth_expiring" if inner.wif.is_some() => {
            // Forced: the backend sends this about five minutes ahead, while
            // the local refresh window is one minute. Without forcing, the
            // event would do nothing at all.
            if let Err(err) = inner.refresh_session(true).await {
                if matches!(err, NexusError::ServiceLocked { .. }) {
                    return Err(err);
                }
                tracing::warn!(error = %err, "session refresh triggered by auth_expiring failed; the current session stays in use");
            }
        }
        "" => {}
        other => tracing::debug!(event = other, "ignoring an unrecognised SSE event"),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schedule_at_caps_at_the_last_entry() {
        let s = vec![Duration::from_secs(60), Duration::from_secs(120)];
        assert_eq!(schedule_at(&s, 0), Duration::from_secs(60));
        assert_eq!(schedule_at(&s, 1), Duration::from_secs(120));
        assert_eq!(schedule_at(&s, 5), Duration::from_secs(120));
    }

    fn transport() -> Result<(), NexusError> {
        Err(NexusError::SyncFailed("connection reset".into()))
    }

    const HOUR: Option<Duration> = Some(Duration::from_secs(3600));
    const BRIEF: Option<Duration> = Some(Duration::from_secs(5));

    #[test]
    fn a_connection_that_held_restarts_the_budget_however_it_ended() {
        let schedule = [Duration::from_secs(300)];
        let mut b = Budget::default();
        let delays: Vec<u64> = [
            (transport(), None),
            (transport(), None),
            (transport(), HOUR),
            (transport(), None),
            (transport(), None),
            (Ok(()), HOUR),
        ]
        .iter()
        .map(|(o, up)| b.after(o, *up, &schedule).as_secs())
        .collect();
        // Never three in a row: no fallback, and the backoff starts again.
        assert_eq!(delays, [1, 2, 1, 1, 2, 1]);
    }

    #[test]
    fn a_connection_that_ends_within_thirty_seconds_counts_as_an_error() {
        let schedule = [Duration::from_secs(300)];
        let mut b = Budget::default();
        let delays: Vec<u64> = (0..3)
            .map(|_| b.after(&Ok(()), BRIEF, &schedule).as_secs())
            .collect();
        assert_eq!(delays, [1, 2, 300]);
    }

    #[test]
    fn a_switched_off_environment_waits_without_a_strike() {
        let schedule = [Duration::from_secs(300)];
        let mut b = Budget::default();
        let off = Err(NexusError::EnvironmentDisabled {
            operation: "stream",
        });
        for _ in 0..5 {
            assert_eq!(b.after(&off, None, &schedule), ENVIRONMENT_HOLD);
        }
        assert_eq!(b.consecutive_errors, 0);
    }

    #[test]
    fn sse_parser_handles_spec_line_endings_multiline_data_and_max_line() {
        // data: before event: dispatches on blank line.
        let mut p = SseParser::new();
        assert!(p.feed(b"data: {}\n").unwrap().is_empty());
        assert!(p.feed(b"event: config.updated\n").unwrap().is_empty());
        assert_eq!(p.feed(b"\n").unwrap(), vec!["config.updated"]);

        // Multi-line data: dispatches exactly once on the blank line.
        let mut p = SseParser::new();
        let evs = p
            .feed(b"event: resync\r\ndata: line1\r\ndata: line2\r\n\r\n")
            .unwrap();
        assert_eq!(evs, vec!["resync"]);

        // Bare \r line endings are supported per WHATWG SSE spec.
        let mut p = SseParser::new();
        let evs = p.feed(b"event: flag.toggled\rdata: {}\r\r").unwrap();
        assert_eq!(evs, vec!["flag.toggled"]);

        // Oversized single line ending in \n must be rejected before draining.
        let mut p = SseParser::new();
        let mut huge = vec![b'x'; MAX_LINE + 10];
        huge.push(b'\n');
        assert!(p.feed(&huge).is_err());
    }

    #[test]
    fn schedule_at_survives_an_empty_schedule() {
        // Unreachable through the public API - configuration validation
        // rejects it - but the arithmetic must not underflow.
        assert_eq!(schedule_at(&[], 0), BACKOFF_MAX);
        assert_eq!(schedule_at(&[], 7), BACKOFF_MAX);
    }
}
