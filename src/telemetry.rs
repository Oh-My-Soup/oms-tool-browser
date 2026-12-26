//! Bounded per-tab browser telemetry: console & network ring buffers, HAR 1.2 export with
//! credential header redaction (`CS-56`), confined download tracking, JS dialog state, and
//! bounded CDP tracing (`CS-37`).

mod network;

use std::{
    collections::VecDeque,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub use self::network::{
    DEFAULT_NETWORK_RING_CAPACITY, MAX_HAR_ENTRIES, MAX_NETWORK_RING_CAPACITY, NetworkEntry,
    NetworkQuery, NetworkRingBuffer, NetworkSnapshot, is_sensitive_header_name,
    is_sensitive_query_param, redact_sensitive_headers, redact_sensitive_url,
};
use crate::{error::BrowserError, path_confinement::sanitize_download_filename};

/// Default console ring buffer capacity per tab (`CS-37`).
pub const DEFAULT_CONSOLE_RING_CAPACITY: usize = 500;

/// Hard maximum console ring buffer capacity per tab (`CS-37`).
pub const MAX_CONSOLE_RING_CAPACITY: usize = 2_000;

/// Maximum bytes retained per captured console message or exception text (`CS-37`).
pub const MAX_CONSOLE_TEXT_BYTES: usize = 16 * 1024;

/// Maximum tracked downloads retained per tab (`CS-37`).
pub const MAX_TRACKED_DOWNLOADS: usize = 200;

/// Maximum accumulated CDP trace payload bytes per tab (`CS-37`).
pub const MAX_TRACE_BYTES: usize = 16 * 1024 * 1024;

/// Maximum trace events collected per trace session (`CS-37`).
pub const MAX_TRACE_EVENTS: usize = 100_000;

/// Redaction marker substituted for sensitive HTTP header and credential values (`CS-56`).
pub const REDACTED_VALUE: &str = "[REDACTED]";

pub(super) fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |dur| u64::try_from(dur.as_millis()).unwrap_or(u64::MAX))
}

fn truncate_utf8(input: &str, max_bytes: usize) -> String {
    if input.len() <= max_bytes {
        return input.to_owned();
    }
    let kept = input.floor_char_boundary(max_bytes);
    let mut out = input.get(..kept).unwrap_or_default().to_owned();
    out.push('…');
    out
}

// ============================================================================
// Console Ring Buffer
// ============================================================================

/// Console message severity level captured via `Runtime.consoleAPICalled` / `Runtime.exceptionThrown`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConsoleLevel {
    Log,
    Info,
    Warn,
    Error,
    Debug,
    PageError,
}

impl ConsoleLevel {
    pub fn from_cdp_console_type(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "warning" | "warn" => Self::Warn,
            "error" | "assert" => Self::Error,
            "info" => Self::Info,
            "debug" | "trace" => Self::Debug,
            "pageerror" | "page_error" => Self::PageError,
            _ => Self::Log,
        }
    }

    /// The name that a [`ConsoleQuery`] uses.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Log => "log",
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Error => "error",
            Self::Debug => "debug",
            Self::PageError => "page_error",
        }
    }
}

/// Single console or uncaught exception entry retained in [`ConsoleRingBuffer`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsoleEntry {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub level: ConsoleLevel,
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stack: Option<String>,
}

/// Query options for reading [`ConsoleRingBuffer`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsoleQuery {
    #[serde(default)]
    pub level: Option<ConsoleLevel>,
    #[serde(default)]
    pub since_seq: Option<u64>,
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub clear: bool,
}

/// Paginated snapshot returned from [`ConsoleRingBuffer::query`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsoleSnapshot {
    pub entries: Vec<ConsoleEntry>,
    pub next_seq: u64,
    pub dropped_count: u64,
}

/// Bounded FIFO ring buffer of console messages and page errors (`CS-37`).
#[derive(Debug, Clone)]
pub struct ConsoleRingBuffer {
    capacity: usize,
    next_seq: u64,
    dropped_count: u64,
    entries: VecDeque<ConsoleEntry>,
}

impl Default for ConsoleRingBuffer {
    fn default() -> Self {
        Self::new(DEFAULT_CONSOLE_RING_CAPACITY)
    }
}

impl ConsoleRingBuffer {
    pub fn new(capacity: usize) -> Self {
        let bounded = capacity.clamp(1, MAX_CONSOLE_RING_CAPACITY);
        Self {
            capacity: bounded,
            next_seq: 1,
            dropped_count: 0,
            entries: VecDeque::with_capacity(bounded.min(64)),
        }
    }

    pub fn push(
        &mut self,
        level: ConsoleLevel,
        text: &str,
        location: Option<String>,
        stack: Option<String>,
    ) -> u64 {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        if self.entries.len() >= self.capacity {
            let _ = self.entries.pop_front();
            self.dropped_count = self.dropped_count.saturating_add(1);
        }
        self.entries.push_back(ConsoleEntry {
            seq,
            timestamp_ms: now_unix_ms(),
            level,
            text: truncate_utf8(text, MAX_CONSOLE_TEXT_BYTES),
            location: location.map(|loc| truncate_utf8(&loc, 1024)),
            stack: stack.map(|stk| truncate_utf8(&stk, MAX_CONSOLE_TEXT_BYTES)),
        });
        seq
    }

    pub fn record_dropped(&mut self, count: u64) {
        self.dropped_count = self.dropped_count.saturating_add(count);
    }

    /// Record a CDP `Runtime.consoleAPICalled` event payload.
    pub fn record_cdp_console_api(&mut self, params: &Value) {
        let kind = params.get("type").and_then(Value::as_str).unwrap_or("log");
        let level = ConsoleLevel::from_cdp_console_type(kind);
        let text = params
            .get("args")
            .and_then(Value::as_array)
            .map_or_default(|args| {
                args.iter()
                    .map(format_remote_arg)
                    .collect::<Vec<_>>()
                    .join(" ")
            });
        let location = extract_stack_location(params.get("stackTrace"));
        self.push(level, &text, location, None);
    }

    /// Record a CDP `Runtime.exceptionThrown` event payload.
    pub fn record_cdp_exception(&mut self, params: &Value) {
        let Some(details) = params.get("exceptionDetails") else {
            return;
        };
        let text = details
            .pointer("/exception/description")
            .or_else(|| details.pointer("/exception/value"))
            .or_else(|| details.get("text"))
            .map_or_else(
                || "uncaught page exception".to_owned(),
                |val| match val {
                    Value::String(text) => text.clone(),
                    other => other.to_string(),
                },
            );
        let location = extract_stack_location(details.get("stackTrace")).or_else(|| {
            let raw_url = details.get("url").and_then(Value::as_str)?;
            let safe_url = redact_sensitive_url(raw_url);
            let line = details
                .get("lineNumber")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let col = details
                .get("columnNumber")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            Some(format!("{safe_url}:{line}:{col}"))
        });
        let stack = details
            .pointer("/exception/description")
            .and_then(Value::as_str)
            .map(str::to_owned);
        self.push(ConsoleLevel::PageError, &text, location, stack);
    }

    pub fn query(&mut self, query: &ConsoleQuery) -> ConsoleSnapshot {
        let mut matched: Vec<ConsoleEntry> = self
            .entries
            .iter()
            .filter(|entry| query.level.is_none_or(|lvl| entry.level == lvl))
            .filter(|entry| query.since_seq.is_none_or(|since| entry.seq > since))
            .cloned()
            .collect();
        if let Some(limit) = query.limit {
            if matched.len() > limit {
                let start = matched.len().saturating_sub(limit);
                matched = matched.split_off(start);
            }
        }
        let dropped = self.dropped_count;
        if query.clear {
            self.entries.clear();
            self.dropped_count = 0;
        }
        ConsoleSnapshot {
            entries: matched,
            next_seq: self.next_seq,
            dropped_count: dropped,
        }
    }
}

fn format_remote_arg(arg: &Value) -> String {
    if let Some(val) = arg.get("value") {
        return match val {
            Value::String(text) => text.clone(),
            other => other.to_string(),
        };
    }
    if let Some(unser) = arg.get("unserializableValue").and_then(Value::as_str) {
        return unser.to_owned();
    }
    arg.get("description")
        .or_else(|| arg.get("className"))
        .or_else(|| arg.get("type"))
        .and_then(Value::as_str)
        .unwrap_or("[object]")
        .to_owned()
}

fn extract_stack_location(stack_trace: Option<&Value>) -> Option<String> {
    let frame = stack_trace?.get("callFrames")?.as_array()?.first()?;
    let raw_url = frame.get("url").and_then(Value::as_str)?;
    if raw_url.is_empty() {
        return None;
    }
    let safe_url = redact_sensitive_url(raw_url);
    let line = frame.get("lineNumber").and_then(Value::as_u64).unwrap_or(0);
    let col = frame
        .get("columnNumber")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    Some(format!("{safe_url}:{line}:{col}"))
}

// ============================================================================
// Download Tracking (Confined Download Dir)
// ============================================================================

/// Lifecycle state of a tracked browser download.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DownloadState {
    InProgress,
    Completed,
    Canceled,
}

/// One browser download tracked inside a confined download directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrackedDownload {
    pub guid: String,
    pub url: String,
    pub suggested_filename: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confined_path: Option<String>,
    pub state: DownloadState,
    pub total_bytes: u64,
    pub received_bytes: u64,
}

/// Bounded per-tab download tracker anchored to a confined directory.
#[derive(Debug, Clone, Default)]
pub struct DownloadTracker {
    download_dir: Option<PathBuf>,
    downloads: VecDeque<TrackedDownload>,
}

impl DownloadTracker {
    pub fn set_download_dir(&mut self, dir: PathBuf) {
        self.download_dir = Some(dir);
    }

    pub fn download_dir(&self) -> Option<&Path> {
        self.download_dir.as_deref()
    }

    pub fn record_will_begin(&mut self, params: &Value) {
        let Some(guid) = params.get("guid").and_then(Value::as_str) else {
            return;
        };
        let url = redact_sensitive_url(
            params
                .get("url")
                .and_then(Value::as_str)
                .unwrap_or_default(),
        );
        let raw_name = params
            .get("suggestedFilename")
            .and_then(Value::as_str)
            .unwrap_or("download.bin");
        let safe_name = sanitize_download_filename(raw_name);
        let confined_path = self
            .download_dir
            .as_ref()
            .map(|dir| dir.join(&safe_name).display().to_string());

        if let Some(existing) = self.downloads.iter_mut().find(|item| item.guid == guid) {
            existing.url = url;
            existing.suggested_filename = safe_name;
            existing.confined_path = confined_path;
            return;
        }
        if self.downloads.len() >= MAX_TRACKED_DOWNLOADS {
            let _ = self.downloads.pop_front();
        }
        self.downloads.push_back(TrackedDownload {
            guid: guid.to_owned(),
            url,
            suggested_filename: safe_name,
            confined_path,
            state: DownloadState::InProgress,
            total_bytes: 0,
            received_bytes: 0,
        });
    }

    pub fn record_progress(&mut self, params: &Value) {
        let Some(guid) = params.get("guid").and_then(Value::as_str) else {
            return;
        };
        let state = match params.get("state").and_then(Value::as_str) {
            Some("completed") => DownloadState::Completed,
            Some("canceled") => DownloadState::Canceled,
            _ => DownloadState::InProgress,
        };
        let total = params
            .get("totalBytes")
            .and_then(Value::as_f64)
            .filter(|val| val.is_finite() && *val >= 0.0)
            .map_or(0, |val| {
                #[expect(
                    clippy::cast_possible_truncation,
                    clippy::cast_sign_loss,
                    reason = "validated non-negative finite byte count"
                )]
                {
                    val as u64
                }
            });
        let received = params
            .get("receivedBytes")
            .and_then(Value::as_f64)
            .filter(|val| val.is_finite() && *val >= 0.0)
            .map_or(0, |val| {
                #[expect(
                    clippy::cast_possible_truncation,
                    clippy::cast_sign_loss,
                    reason = "validated non-negative finite byte count"
                )]
                {
                    val as u64
                }
            });

        if let Some(entry) = self.downloads.iter_mut().find(|item| item.guid == guid) {
            entry.state = state;
            if total > 0 {
                entry.total_bytes = total;
            }
            entry.received_bytes = received;
        } else {
            if self.downloads.len() >= MAX_TRACKED_DOWNLOADS {
                let _ = self.downloads.pop_front();
            }
            self.downloads.push_back(TrackedDownload {
                guid: guid.to_owned(),
                url: String::new(),
                suggested_filename: "download.bin".to_owned(),
                confined_path: None,
                state,
                total_bytes: total,
                received_bytes: received,
            });
        }
    }

    pub fn list(&self) -> Vec<TrackedDownload> {
        self.downloads.iter().cloned().collect()
    }

    pub fn clear(&mut self) {
        self.downloads.clear();
    }
}

// ============================================================================
// JavaScript Dialog Handling
// ============================================================================

/// Automatic JavaScript dialog handling policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DialogPolicy {
    Accept,
    Dismiss,
}

/// Snapshot of any currently open JavaScript `alert`/`confirm`/`prompt`/`beforeunload` dialog.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DialogState {
    pub open: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dialog_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_prompt: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<DialogPolicy>,
}

/// Per-tab dialog state and auto-handle policy tracker.
#[derive(Debug, Clone, Default)]
pub struct DialogTracker {
    policy: Option<DialogPolicy>,
    pending: Option<PendingDialog>,
}

#[derive(Debug, Clone)]
struct PendingDialog {
    dialog_type: String,
    message: String,
    url: String,
    default_prompt: Option<String>,
}

impl DialogTracker {
    pub fn set_policy(&mut self, policy: Option<DialogPolicy>) {
        self.policy = policy;
    }

    pub const fn policy(&self) -> Option<DialogPolicy> {
        self.policy
    }

    pub fn record_opening(&mut self, params: &Value) -> Option<DialogPolicy> {
        let dialog_type = params
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("alert")
            .to_owned();
        let message = truncate_utf8(
            params
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or_default(),
            4096,
        );
        let url = redact_sensitive_url(
            params
                .get("url")
                .and_then(Value::as_str)
                .unwrap_or_default(),
        );
        let default_prompt = params
            .get("defaultPrompt")
            .and_then(Value::as_str)
            .map(|val| truncate_utf8(val, 4096));

        self.pending = Some(PendingDialog {
            dialog_type,
            message,
            url,
            default_prompt,
        });
        self.policy
    }

    pub fn record_closed(&mut self) {
        self.pending = None;
    }

    pub fn state(&self) -> DialogState {
        match &self.pending {
            Some(dialog) => DialogState {
                open: true,
                dialog_type: Some(dialog.dialog_type.clone()),
                message: Some(dialog.message.clone()),
                url: Some(dialog.url.clone()),
                default_prompt: dialog.default_prompt.clone(),
                policy: self.policy,
            },
            None => DialogState {
                open: false,
                policy: self.policy,
                ..DialogState::default()
            },
        }
    }
}

// ============================================================================
// Bounded CDP Trace Collector
// ============================================================================

/// Summary returned when stopping a CDP trace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceStopReport {
    pub event_count: usize,
    pub byte_size: usize,
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saved_path: Option<String>,
    pub trace_events: Vec<Value>,
}

/// Bounded in-memory collector for `Tracing.dataCollected` chunks (`CS-37`).
#[derive(Debug, Default)]
pub struct TraceCollector {
    active: bool,
    completed: bool,
    truncated: bool,
    approx_bytes: usize,
    events: Vec<Value>,
}

impl TraceCollector {
    pub fn start(&mut self) -> Result<(), BrowserError> {
        if self.active {
            return Err(BrowserError::InvalidArgument(
                "CDP trace is already active on this tab; call `trace_stop` first".to_owned(),
            ));
        }
        self.active = true;
        self.completed = false;
        self.truncated = false;
        self.approx_bytes = 0;
        self.events.clear();
        Ok(())
    }

    pub const fn is_active(&self) -> bool {
        self.active
    }

    pub const fn is_completed(&self) -> bool {
        self.completed
    }

    pub fn record_data_collected(&mut self, params: &Value) {
        if !self.active {
            return;
        }
        let Some(chunk) = params.get("value").and_then(Value::as_array) else {
            return;
        };
        for event in chunk {
            if self.events.len() >= MAX_TRACE_EVENTS || self.approx_bytes >= MAX_TRACE_BYTES {
                self.truncated = true;
                break;
            }
            let est = event.to_string().len();
            if self.approx_bytes.saturating_add(est) > MAX_TRACE_BYTES {
                self.truncated = true;
                break;
            }
            self.approx_bytes = self.approx_bytes.saturating_add(est);
            self.events.push(event.clone());
        }
    }

    pub fn record_complete(&mut self) {
        self.completed = true;
    }

    pub fn finish(&mut self) -> Result<(Vec<Value>, usize, bool), BrowserError> {
        if !self.active {
            return Err(BrowserError::InvalidArgument(
                "no active CDP trace on this tab; call `trace_start` first".to_owned(),
            ));
        }
        self.active = false;
        self.completed = false;
        let bytes = self.approx_bytes;
        let truncated = self.truncated;
        self.approx_bytes = 0;
        self.truncated = false;
        let events = std::mem::take(&mut self.events);
        Ok((events, bytes, truncated))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn console_ring_buffer_bounds_entries_and_tracks_evictions() {
        let mut ring = ConsoleRingBuffer::new(2);
        ring.push(ConsoleLevel::Log, "first", None, None);
        ring.push(ConsoleLevel::Warn, "second", None, None);
        ring.push(ConsoleLevel::Error, "third", None, None);

        let snap = ring.query(&ConsoleQuery::default());
        assert_eq!(snap.dropped_count, 1);
        assert_eq!(snap.entries.len(), 2);
        assert_eq!(snap.entries[0].text, "second");
        assert_eq!(snap.entries[1].text, "third");
        assert_eq!(snap.next_seq, 4);

        let errors_only = ring.query(&ConsoleQuery {
            level: Some(ConsoleLevel::Error),
            clear: true,
            ..ConsoleQuery::default()
        });
        assert_eq!(errors_only.entries.len(), 1);
        assert_eq!(errors_only.entries[0].level, ConsoleLevel::Error);
        assert_eq!(
            ring.query(&ConsoleQuery::default()).entries,
            [] as [ConsoleEntry; 0]
        );
    }

    #[test]
    fn downloads_dialogs_and_console_locations_redact_sensitive_urls() {
        let mut downloads = DownloadTracker::default();
        downloads.record_will_begin(&serde_json::json!({
            "guid": "dl-1",
            "url": "https://ghp_dl_secret@files.example.com/a.zip?sig=s3-sig-secret&X-Amz-Security-Token=aws-tok#access_token=frag-dl",
            "suggestedFilename": "a.zip"
        }));
        let listed = downloads.list();
        assert_eq!(listed.len(), 1);
        for secret in ["ghp_dl_secret", "s3-sig-secret", "aws-tok", "frag-dl"] {
            assert!(
                !listed[0].url.contains(secret),
                "download url leaked `{secret}`: {}",
                listed[0].url
            );
        }

        let mut dialogs = DialogTracker::default();
        dialogs.record_opening(&serde_json::json!({
            "type": "alert",
            "message": "Continue?",
            "url": "https://portal.example.com/cb?api_key=dlg-key#id_token=dlg-jwt"
        }));
        let dlg_url = dialogs.state().url.expect("dialog url");
        assert!(!dlg_url.contains("dlg-key"), "{dlg_url}");
        assert!(!dlg_url.contains("dlg-jwt"), "{dlg_url}");

        let mut console = ConsoleRingBuffer::new(4);
        console.record_cdp_console_api(&serde_json::json!({
            "type": "log",
            "args": [{ "value": "hi" }],
            "stackTrace": {
                "callFrames": [{
                    "url": "https://tok_user@cdn.example.com/app.js?token=stack-tok#session_token=stack-frag",
                    "lineNumber": 10,
                    "columnNumber": 2
                }]
            }
        }));
        console.record_cdp_exception(&serde_json::json!({
            "exceptionDetails": {
                "text": "boom",
                "url": "https://app.example.com/page?code=exc-code#access_token=exc-frag",
                "lineNumber": 4,
                "columnNumber": 1
            }
        }));
        let snap = console.query(&ConsoleQuery::default());
        assert_eq!(snap.entries.len(), 2);
        let loc_0 = snap.entries[0].location.as_deref().expect("console loc");
        for secret in ["tok_user", "stack-tok", "stack-frag"] {
            assert!(
                !loc_0.contains(secret),
                "console location leaked `{secret}`: {loc_0}"
            );
        }
        let loc_1 = snap.entries[1].location.as_deref().expect("exc loc");
        for secret in ["exc-code", "exc-frag"] {
            assert!(
                !loc_1.contains(secret),
                "exception location leaked `{secret}`: {loc_1}"
            );
        }
    }
}
