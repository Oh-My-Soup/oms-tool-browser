//! Bounded network request ring buffer and W3C HAR 1.2 exporter with credential header redaction
//! (`CS-37`, `CS-56`).

use std::collections::{BTreeMap, VecDeque};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{REDACTED_VALUE, now_unix_ms};

/// Default network request ring buffer capacity per tab (`CS-37`).
pub const DEFAULT_NETWORK_RING_CAPACITY: usize = 500;

/// Hard maximum network request ring buffer capacity per tab (`CS-37`).
pub const MAX_NETWORK_RING_CAPACITY: usize = 2_000;

/// Maximum entries serialized in a single HAR 1.2 export (`CS-37`).
pub const MAX_HAR_ENTRIES: usize = 1_000;

const SENSITIVE_HEADER_NAMES: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "www-authenticate",
    "proxy-authenticate",
    "authentication-info",
    "proxy-authentication-info",
    "cookie",
    "set-cookie",
    "cookie2",
    "set-cookie2",
    "api-key",
    "apikey",
    "x-api-key",
    "x-apikey",
    "x-goog-api-key",
    "x-auth-token",
    "x-csrf-token",
    "x-xsrf-token",
    "x-session-id",
    "session-id",
    "x-access-key",
    "x-secret-key",
    "x-signature",
    "x-hub-signature",
    "x-hub-signature-256",
];

const SENSITIVE_HEADER_FRAGMENTS: &[&str] = &[
    "secret",
    "token",
    "api-key",
    "apikey",
    "api_key",
    "session",
    "password",
    "passwd",
    "credential",
    "cookie",
    "auth",
    "csrf",
    "xsrf",
    "private-key",
    "private_key",
    "access-key",
    "access_key",
    "subscription-key",
];

const SENSITIVE_QUERY_EXACT: &[&str] = &[
    "key",
    "sig",
    "signature",
    "jwt",
    "sid",
    "pwd",
    "pass",
    "auth",
    "oauth",
    "code",
    "sas",
];

const SENSITIVE_QUERY_FRAGMENTS: &[&str] = &[
    "token",
    "secret",
    "api_key",
    "api-key",
    "apikey",
    "access_key",
    "access-key",
    "private_key",
    "private-key",
    "password",
    "passwd",
    "credential",
    "session",
    "auth",
    "signature",
    "csrf",
    "xsrf",
    "jwt",
    "bearer",
];

/// Check whether an HTTP header name carries credentials or session secrets (`CS-56`).
pub fn is_sensitive_header_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    SENSITIVE_HEADER_NAMES.contains(&lower.as_str())
        || SENSITIVE_HEADER_FRAGMENTS
            .iter()
            .any(|frag| lower.contains(frag))
}

/// Check whether a URL query parameter name carries credentials or session secrets (`CS-56`).
pub fn is_sensitive_query_param(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    SENSITIVE_QUERY_EXACT.contains(&lower.as_str())
        || SENSITIVE_QUERY_FRAGMENTS
            .iter()
            .any(|frag| lower.contains(frag))
}

/// Redact sensitive query parameters, fragment parameters, and any userinfo credentials
/// (username or password) in a URL string (`CS-56`).
pub fn redact_sensitive_url(raw_url: &str) -> String {
    let Ok(mut parsed) = url::Url::parse(raw_url) else {
        return raw_url.to_owned();
    };
    let mut changed = false;
    if !parsed.username().is_empty() && parsed.set_username(REDACTED_VALUE).is_ok() {
        changed = true;
    }
    if parsed.password().is_some() && parsed.set_password(Some(REDACTED_VALUE)).is_ok() {
        changed = true;
    }
    if parsed.query().is_some() {
        let mut any_query_sensitive = false;
        let pairs: Vec<(String, String, bool)> = parsed
            .query_pairs()
            .map(|(key, val)| {
                let sensitive = is_sensitive_query_param(&key);
                if sensitive {
                    any_query_sensitive = true;
                }
                (key.into_owned(), val.into_owned(), sensitive)
            })
            .collect();
        if any_query_sensitive {
            changed = true;
            let mut encoded_parts = Vec::with_capacity(pairs.len());
            for (key, val, sensitive) in pairs {
                let enc_key: String =
                    url::form_urlencoded::byte_serialize(key.as_bytes()).collect();
                let enc_val: String = if sensitive {
                    REDACTED_VALUE.to_owned()
                } else {
                    url::form_urlencoded::byte_serialize(val.as_bytes()).collect()
                };
                encoded_parts.push(format!("{enc_key}={enc_val}"));
            }
            parsed.set_query(Some(&encoded_parts.join("&")));
        }
    }
    if let Some(fragment) = parsed.fragment().map(str::to_owned) {
        if let Some(redacted_fragment) = redact_sensitive_fragment(&fragment) {
            parsed.set_fragment(Some(&redacted_fragment));
            changed = true;
        }
    }
    if changed {
        parsed.into()
    } else {
        raw_url.to_owned()
    }
}

fn redact_sensitive_fragment(fragment: &str) -> Option<String> {
    if let Some((prefix, query_part)) = fragment.split_once('?') {
        let redacted_prefix = redact_fragment_pairs(prefix);
        let redacted_query = redact_fragment_pairs(query_part);
        if redacted_prefix.is_none() && redacted_query.is_none() {
            return None;
        }
        return Some(format!(
            "{}?{}",
            redacted_prefix.as_deref().unwrap_or(prefix),
            redacted_query.as_deref().unwrap_or(query_part)
        ));
    }
    redact_fragment_pairs(fragment)
}

fn redact_fragment_pairs(segment: &str) -> Option<String> {
    if !segment.contains('=') {
        return None;
    }
    let mut changed = false;
    let mut parts = Vec::new();
    for item in segment.split('&') {
        if let Some((raw_key, _)) = item.split_once('=') {
            let decoded_key = url::form_urlencoded::parse(raw_key.as_bytes())
                .next()
                .map_or_else(|| raw_key.to_owned(), |(key, _)| key.into_owned());
            if is_sensitive_query_param(&decoded_key) {
                changed = true;
                parts.push(format!("{raw_key}={REDACTED_VALUE}"));
                continue;
            }
        }
        parts.push(item.to_owned());
    }
    changed.then(|| parts.join("&"))
}

/// Return a copy of `headers` with all sensitive header values replaced by [`REDACTED_VALUE`].
pub fn redact_sensitive_headers(headers: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    headers
        .iter()
        .map(|(name, val)| {
            let safe_val = if is_sensitive_header_name(name) {
                REDACTED_VALUE.to_owned()
            } else {
                val.clone()
            };
            (name.clone(), safe_val)
        })
        .collect()
}

/// Captured network request/response entry retained in [`NetworkRingBuffer`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NetworkEntry {
    pub seq: u64,
    pub request_id: String,
    pub started_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<f64>,
    pub method: String,
    pub url: String,
    pub resource_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    #[serde(default)]
    pub request_headers: BTreeMap<String, String>,
    #[serde(default)]
    pub response_headers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encoded_data_length: Option<u64>,
    #[serde(default)]
    pub failed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_text: Option<String>,
}

impl NetworkEntry {
    /// Return a detached copy with all credential/cookie headers and secret URL parameters
    /// redacted (`CS-56`).
    pub fn redacted(&self) -> Self {
        Self {
            url: redact_sensitive_url(&self.url),
            request_headers: redact_sensitive_headers(&self.request_headers),
            response_headers: redact_sensitive_headers(&self.response_headers),
            ..self.clone()
        }
    }
}

/// Query filter for reading [`NetworkRingBuffer`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkQuery {
    #[serde(default)]
    pub filter: Option<String>,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub resource_type: Option<String>,
    #[serde(default)]
    pub status: Option<u16>,
    #[serde(default)]
    pub since_seq: Option<u64>,
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub clear: bool,
}

/// Snapshot returned from [`NetworkRingBuffer::query`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NetworkSnapshot {
    pub entries: Vec<NetworkEntry>,
    pub next_seq: u64,
    pub dropped_count: u64,
}

/// Bounded FIFO ring buffer of network requests/responses supporting HAR 1.2 export (`CS-37`).
#[derive(Debug, Clone)]
pub struct NetworkRingBuffer {
    capacity: usize,
    next_seq: u64,
    dropped_count: u64,
    entries: VecDeque<NetworkEntry>,
    cdp_start_timestamps: BTreeMap<String, f64>,
}

impl Default for NetworkRingBuffer {
    fn default() -> Self {
        Self::new(DEFAULT_NETWORK_RING_CAPACITY)
    }
}

impl NetworkRingBuffer {
    pub fn new(capacity: usize) -> Self {
        let bounded = capacity.clamp(1, MAX_NETWORK_RING_CAPACITY);
        Self {
            capacity: bounded,
            next_seq: 1,
            dropped_count: 0,
            entries: VecDeque::with_capacity(bounded.min(64)),
            cdp_start_timestamps: BTreeMap::new(),
        }
    }

    pub fn record_dropped(&mut self, count: u64) {
        self.dropped_count = self.dropped_count.saturating_add(count);
    }

    /// Record CDP `Network.requestWillBeSent`.
    pub fn record_request_will_be_sent(&mut self, params: &Value) {
        let Some(request_id) = params.get("requestId").and_then(Value::as_str) else {
            return;
        };
        let raw_url = params
            .pointer("/request/url")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let url = redact_sensitive_url(raw_url);
        let method = params
            .pointer("/request/method")
            .and_then(Value::as_str)
            .unwrap_or("GET")
            .to_ascii_uppercase();
        let resource_type = params
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("Other")
            .to_owned();
        let request_headers = extract_headers(params.pointer("/request/headers"));
        if let Some(ts) = params.get("timestamp").and_then(Value::as_f64) {
            self.cdp_start_timestamps.insert(request_id.to_owned(), ts);
        }

        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        if self.entries.len() >= self.capacity {
            if let Some(evicted) = self.entries.pop_front() {
                self.cdp_start_timestamps.remove(&evicted.request_id);
            }
            self.dropped_count = self.dropped_count.saturating_add(1);
        }
        self.entries.push_back(NetworkEntry {
            seq,
            request_id: request_id.to_owned(),
            started_at_ms: now_unix_ms(),
            duration_ms: None,
            method,
            url,
            resource_type,
            status: None,
            status_text: None,
            mime_type: None,
            request_headers: redact_sensitive_headers(&request_headers),
            response_headers: BTreeMap::new(),
            encoded_data_length: None,
            failed: false,
            error_text: None,
        });
    }

    /// Record CDP `Network.responseReceived`.
    pub fn record_response_received(&mut self, params: &Value) {
        let Some(request_id) = params.get("requestId").and_then(Value::as_str) else {
            return;
        };
        let Some(entry) = self
            .entries
            .iter_mut()
            .rev()
            .find(|item| item.request_id == request_id)
        else {
            return;
        };
        if let Some(status) = params
            .pointer("/response/status")
            .and_then(Value::as_u64)
            .and_then(|val| u16::try_from(val).ok())
        {
            entry.status = Some(status);
        }
        if let Some(text) = params
            .pointer("/response/statusText")
            .and_then(Value::as_str)
        {
            entry.status_text = Some(text.to_owned());
        }
        if let Some(mime) = params.pointer("/response/mimeType").and_then(Value::as_str) {
            entry.mime_type = Some(mime.to_owned());
        }
        let resp_headers = extract_headers(params.pointer("/response/headers"));
        if !resp_headers.is_empty() {
            entry.response_headers = redact_sensitive_headers(&resp_headers);
        }
    }

    /// Record CDP `Network.loadingFinished`.
    pub fn record_loading_finished(&mut self, params: &Value) {
        let Some(request_id) = params.get("requestId").and_then(Value::as_str) else {
            return;
        };
        let duration_ms = params
            .get("timestamp")
            .and_then(Value::as_f64)
            .and_then(|end_ts| {
                self.cdp_start_timestamps
                    .get(request_id)
                    .map(|start_ts| ((end_ts - *start_ts) * 1000.0).max(0.0))
            });
        if let Some(entry) = self
            .entries
            .iter_mut()
            .rev()
            .find(|item| item.request_id == request_id)
        {
            if let Some(dur) = duration_ms {
                entry.duration_ms = Some(dur);
            }
            if let Some(len) = params
                .get("encodedDataLength")
                .and_then(Value::as_f64)
                .filter(|val| val.is_finite() && *val >= 0.0)
            {
                #[expect(
                    clippy::cast_possible_truncation,
                    clippy::cast_sign_loss,
                    reason = "validated non-negative finite byte count"
                )]
                {
                    entry.encoded_data_length = Some(len as u64);
                }
            }
        }
    }

    /// Record CDP `Network.loadingFailed`.
    pub fn record_loading_failed(&mut self, params: &Value) {
        let Some(request_id) = params.get("requestId").and_then(Value::as_str) else {
            return;
        };
        if let Some(entry) = self
            .entries
            .iter_mut()
            .rev()
            .find(|item| item.request_id == request_id)
        {
            entry.failed = true;
            entry.error_text = params
                .get("errorText")
                .and_then(Value::as_str)
                .map(str::to_owned);
        }
    }

    pub fn query(&mut self, query: &NetworkQuery) -> NetworkSnapshot {
        let mut matched: Vec<NetworkEntry> = self
            .entries
            .iter()
            .filter(|entry| {
                query
                    .filter
                    .as_deref()
                    .is_none_or(|pat| entry.url.contains(pat))
            })
            .filter(|entry| {
                query
                    .method
                    .as_deref()
                    .is_none_or(|method| entry.method.eq_ignore_ascii_case(method))
            })
            .filter(|entry| {
                query
                    .resource_type
                    .as_deref()
                    .is_none_or(|kind| entry.resource_type.eq_ignore_ascii_case(kind))
            })
            .filter(|entry| query.status.is_none_or(|code| entry.status == Some(code)))
            .filter(|entry| query.since_seq.is_none_or(|since| entry.seq > since))
            .map(NetworkEntry::redacted)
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
            self.cdp_start_timestamps.clear();
            self.dropped_count = 0;
        }
        NetworkSnapshot {
            entries: matched,
            next_seq: self.next_seq,
            dropped_count: dropped,
        }
    }

    /// Build a bounded W3C HAR 1.2 JSON object from retained network entries with sensitive
    /// credential headers redacted (`CS-56`).
    pub fn export_har(&self, page_url: &str, max_entries: Option<usize>) -> Value {
        let limit = max_entries.unwrap_or(MAX_HAR_ENTRIES).min(MAX_HAR_ENTRIES);
        let start = self.entries.len().saturating_sub(limit);
        let har_entries: Vec<Value> = self
            .entries
            .iter()
            .skip(start)
            .map(|entry| {
                let safe = entry.redacted();
                let req_headers: Vec<Value> = safe
                    .request_headers
                    .iter()
                    .map(|(name, value)| json!({ "name": name, "value": value }))
                    .collect();
                let resp_headers: Vec<Value> = safe
                    .response_headers
                    .iter()
                    .map(|(name, value)| json!({ "name": name, "value": value }))
                    .collect();
                let query_string: Vec<Value> = url::Url::parse(&safe.url).map_or_default(|parsed| {
                    parsed
                        .query_pairs()
                        .map(|(key, val)| {
                            let safe_val = if is_sensitive_query_param(&key) {
                                REDACTED_VALUE.to_owned()
                            } else {
                                val.into_owned()
                            };
                            json!({ "name": key, "value": safe_val })
                        })
                        .collect()
                });
                let time_ms = safe.duration_ms.unwrap_or(0.0);
                json!({
                    "startedDateTime": format_unix_ms_iso8601(safe.started_at_ms),
                    "time": time_ms,
                    "request": {
                        "method": safe.method,
                        "url": safe.url,
                        "httpVersion": "HTTP/1.1",
                        "cookies": [],
                        "headers": req_headers,
                        "queryString": query_string,
                        "headersSize": -1,
                        "bodySize": -1,
                    },
                    "response": {
                        "status": safe.status.unwrap_or(0),
                        "statusText": safe.status_text.unwrap_or_default(),
                        "httpVersion": "HTTP/1.1",
                        "cookies": [],
                        "headers": resp_headers,
                        "content": {
                            "size": safe.encoded_data_length.unwrap_or(0),
                            "mimeType": safe.mime_type.unwrap_or_else(|| "application/octet-stream".to_owned()),
                        },
                        "redirectURL": "",
                        "headersSize": -1,
                        "bodySize": safe.encoded_data_length.map_or(-1_i64, |val| i64::try_from(val).unwrap_or(i64::MAX)),
                    },
                    "cache": {},
                    "timings": {
                        "send": 0,
                        "wait": time_ms,
                        "receive": 0,
                    },
                    "_resourceType": safe.resource_type,
                    "_failed": safe.failed,
                    "_errorText": safe.error_text,
                })
            })
            .collect();

        let safe_page_url = redact_sensitive_url(page_url);
        json!({
            "log": {
                "version": "1.2",
                "creator": {
                    "name": "oms-tool-browser",
                    "version": env!("CARGO_PKG_VERSION"),
                },
                "pages": [{
                    "startedDateTime": format_unix_ms_iso8601(now_unix_ms()),
                    "id": "page_1",
                    "title": safe_page_url,
                    "pageTimings": {},
                }],
                "entries": har_entries,
            }
        })
    }
}

fn extract_headers(value: Option<&Value>) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let Some(obj) = value.and_then(Value::as_object) else {
        return map;
    };
    for (name, val) in obj {
        let text = match val {
            Value::String(text) => text.clone(),
            other => other.to_string(),
        };
        map.insert(name.clone(), text);
    }
    map
}

fn format_unix_ms_iso8601(unix_ms: u64) -> String {
    let total_secs = unix_ms / 1000;
    let millis = unix_ms % 1000;
    let days = total_secs / 86_400;
    let secs_of_day = total_secs % 86_400;
    let hours = secs_of_day / 3600;
    let minutes = (secs_of_day % 3600) / 60;
    let seconds = secs_of_day % 60;
    let (year, month, day) = civil_from_unix_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hours:02}:{minutes:02}:{seconds:02}.{millis:03}Z")
}

/// Howard Hinnant's civil-from-days conversion (pure checked integer arithmetic, zero deps).
fn civil_from_unix_days(unix_days: u64) -> (i64, u32, u32) {
    let z = i64::try_from(unix_days)
        .unwrap_or(0)
        .saturating_add(719_468);
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let adjusted_year = if month <= 2 { year + 1 } else { year };
    (
        adjusted_year,
        u32::try_from(month).unwrap_or(1),
        u32::try_from(day).unwrap_or(1),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_ring_buffer_redacts_credential_headers_and_exports_har() {
        let mut ring = NetworkRingBuffer::new(10);
        ring.record_request_will_be_sent(&json!({
            "requestId": "req-1",
            "timestamp": 100.0,
            "type": "XHR",
            "request": {
                "url": "https://api.example.com/v1/items?page=2",
                "method": "POST",
                "headers": {
                    "Authorization": "Bearer super-secret-jwt",
                    "Cookie": "session=top-secret",
                    "Accept": "application/json"
                }
            }
        }));
        ring.record_response_received(&json!({
            "requestId": "req-1",
            "response": {
                "status": 200,
                "statusText": "OK",
                "mimeType": "application/json",
                "headers": {
                    "Set-Cookie": "sid=secret-cookie",
                    "Content-Type": "application/json"
                }
            }
        }));
        ring.record_loading_finished(&json!({
            "requestId": "req-1",
            "timestamp": 100.25,
            "encodedDataLength": 512.0
        }));

        let snap = ring.query(&NetworkQuery::default());
        assert_eq!(snap.entries.len(), 1);
        assert_eq!(
            snap.entries[0]
                .request_headers
                .get("Authorization")
                .map(String::as_str),
            Some(REDACTED_VALUE)
        );
        assert_eq!(
            snap.entries[0]
                .request_headers
                .get("Cookie")
                .map(String::as_str),
            Some(REDACTED_VALUE)
        );
        assert_eq!(
            snap.entries[0]
                .response_headers
                .get("Set-Cookie")
                .map(String::as_str),
            Some(REDACTED_VALUE)
        );
        assert_eq!(
            snap.entries[0]
                .request_headers
                .get("Accept")
                .map(String::as_str),
            Some("application/json")
        );

        let har = ring.export_har("https://api.example.com/", None);
        let serialized = har.to_string();
        assert!(!serialized.contains("super-secret-jwt"));
        assert!(!serialized.contains("top-secret"));
        assert!(!serialized.contains("secret-cookie"));
        assert_eq!(har["log"]["version"], "1.2");
        assert_eq!(har["log"]["entries"][0]["response"]["status"], 200);
        assert_eq!(
            har["log"]["entries"][0]["request"]["queryString"][0]["name"],
            "page"
        );
    }

    #[test]
    fn sensitive_headers_and_secret_query_params_are_redacted_in_ring_and_har() {
        for sensitive in [
            "api-key",
            "apikey",
            "X-Goog-Api-Key",
            "X-Session-Id",
            "WWW-Authenticate",
            "Proxy-Authenticate",
            "Authorization",
            "X-Api-Key",
        ] {
            assert!(
                is_sensitive_header_name(sensitive),
                "expected `{sensitive}` to be redacted"
            );
        }
        for safe in ["Accept", "Content-Type", "X-Request-Id", "Cache-Control"] {
            assert!(
                !is_sensitive_header_name(safe),
                "expected `{safe}` not to be redacted"
            );
        }

        let mut ring = NetworkRingBuffer::new(10);
        ring.record_request_will_be_sent(&json!({
            "requestId": "req-secret",
            "timestamp": 200.0,
            "type": "Fetch",
            "request": {
                "url": "https://api.example.com/v1/data?page=3&api_key=sk-live-secret&access_token=tok-xyz&sig=hmac-val",
                "method": "GET",
                "headers": {
                    "api-key": "hdr-api-key-val",
                    "apikey": "hdr-apikey-val",
                    "X-Goog-Api-Key": "hdr-goog-val",
                    "X-Session-Id": "hdr-sess-val",
                    "Accept": "application/json"
                }
            }
        }));
        ring.record_response_received(&json!({
            "requestId": "req-secret",
            "response": {
                "status": 401,
                "statusText": "Unauthorized",
                "mimeType": "application/json",
                "headers": {
                    "WWW-Authenticate": "Bearer realm=\"secret-realm\"",
                    "Proxy-Authenticate": "Basic realm=\"proxy-secret\""
                }
            }
        }));

        let snap = ring.query(&NetworkQuery::default());
        let snap_json = serde_json::to_string(&snap).expect("serialize");
        for leaked in [
            "sk-live-secret",
            "tok-xyz",
            "hmac-val",
            "hdr-api-key-val",
            "hdr-apikey-val",
            "hdr-goog-val",
            "hdr-sess-val",
            "secret-realm",
            "proxy-secret",
        ] {
            assert!(
                !snap_json.contains(leaked),
                "network snapshot leaked `{leaked}`"
            );
        }
        assert!(snap.entries[0].url.contains("page=3"));

        let har = ring.export_har("https://portal.example.com/cb?code=oauth-secret-code", None);
        let har_json = har.to_string();
        for leaked in [
            "sk-live-secret",
            "tok-xyz",
            "hmac-val",
            "oauth-secret-code",
            "hdr-api-key-val",
            "hdr-goog-val",
            "hdr-sess-val",
            "secret-realm",
            "proxy-secret",
        ] {
            assert!(!har_json.contains(leaked), "HAR leaked `{leaked}`");
        }
        let qs = har["log"]["entries"][0]["request"]["queryString"]
            .as_array()
            .expect("queryString");
        assert!(
            qs.iter()
                .any(|param| param["name"] == "page" && param["value"] == "3")
        );
        assert!(
            qs.iter()
                .any(|param| param["name"] == "api_key" && param["value"] == REDACTED_VALUE)
        );
        assert!(
            qs.iter()
                .any(|param| param["name"] == "access_token" && param["value"] == REDACTED_VALUE)
        );
        assert!(
            qs.iter()
                .any(|param| param["name"] == "sig" && param["value"] == REDACTED_VALUE)
        );
    }

    #[test]
    fn redact_sensitive_url_scrubs_fragments_username_only_userinfo_and_har_page_url() {
        let fragment_url = "https://app.example.com/callback#access_token=oauth-secret&id_token=jwt-secret&state=ok";
        let redacted_frag = redact_sensitive_url(fragment_url);
        assert!(!redacted_frag.contains("oauth-secret"), "{redacted_frag}");
        assert!(!redacted_frag.contains("jwt-secret"), "{redacted_frag}");
        assert!(redacted_frag.contains("state=ok"), "{redacted_frag}");
        assert!(
            redacted_frag.contains("access_token=[REDACTED]"),
            "{redacted_frag}"
        );

        let spa_frag_url = "https://app.example.com/#/oauth/callback?code=code-secret&access%5Ftoken=enc-tok&page=2";
        let redacted_spa = redact_sensitive_url(spa_frag_url);
        assert!(!redacted_spa.contains("code-secret"), "{redacted_spa}");
        assert!(!redacted_spa.contains("enc-tok"), "{redacted_spa}");
        assert!(redacted_spa.contains("/oauth/callback?"), "{redacted_spa}");
        assert!(redacted_spa.contains("page=2"), "{redacted_spa}");

        let benign_anchor = "https://docs.example.com/guide#section-2";
        assert_eq!(redact_sensitive_url(benign_anchor), benign_anchor);

        let username_only = "https://ghp_secret_pat_token@github.example.com/org/repo";
        let redacted_user = redact_sensitive_url(username_only);
        assert!(
            !redacted_user.contains("ghp_secret_pat_token"),
            "{redacted_user}"
        );

        let user_and_pass = "https://svc_user:super_secret_pw@api.example.com/v1";
        let redacted_both = redact_sensitive_url(user_and_pass);
        assert!(!redacted_both.contains("svc_user"), "{redacted_both}");
        assert!(
            !redacted_both.contains("super_secret_pw"),
            "{redacted_both}"
        );

        let ring = NetworkRingBuffer::new(4);
        let har = ring.export_har(fragment_url, None);
        let har_text = har.to_string();
        assert!(!har_text.contains("oauth-secret"), "{har_text}");
        assert!(!har_text.contains("jwt-secret"), "{har_text}");
    }
}
