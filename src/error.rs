//! Domain error types for `oms-tool-browser` (RFC-0001 v5 §4.3, B5).

use oms_sdk::SdkError;
use oms_wire::WireError;
use thiserror::Error;

/// Typed errors emitted by the CDP client, SSRF/origin policy engine, ARIA snapshot
/// compiler, and `BrowserSupervisor`.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum BrowserError {
    /// Target URL matched an unconditional SSRF / cloud-metadata / link-local block rule.
    #[error("[SsrfBlocked] blocked SSRF endpoint `{url}`: {reason}")]
    SsrfBlocked { url: String, reason: String },

    /// Target URL uses a forbidden or unapproved URI scheme (`file://`, `chrome://`, `devtools://`, `javascript:`, `data:`).
    #[error("[SchemeDenied] refused URI scheme `{scheme}` for `{url}`")]
    SchemeDenied { scheme: String, url: String },

    /// Target URL origin is not granted by `NetworkConnect` capabilities.
    #[error("[OriginNotGranted] origin `{origin}` is not authorized for `{url}`")]
    OriginNotGranted { origin: String, url: String },

    /// Mid-navigation or redirect `Page.frameNavigated` hopped to an ungranted or SSRF origin (RFC-0001 B5).
    #[error(
        "[RedirectOriginDenied] navigation from `{from_origin}` redirected to unauthorized URL `{to_url}`: {reason}"
    )]
    RedirectOriginDenied {
        from_origin: String,
        to_url: String,
        reason: String,
    },

    /// `evaluate` action invoked without explicit `BrowserEval` capability grant.
    #[error("[EvalCapabilityDenied] browser JavaScript evaluation denied: {reason}")]
    EvalCapabilityDenied { reason: String },

    /// Raw `storage_state` credential export invoked without explicit raw-secret capability grant.
    #[error(
        "[StorageStateCapabilityDenied] browser storage_state credential export denied: {reason}"
    )]
    StorageStateCapabilityDenied { reason: String },

    /// `[ref=eN]` handle is missing or invalidated by a subsequent navigation/snapshot.
    #[error(
        "[StaleAriaRef] ARIA element handle `{aria_ref}` not found in active snapshot; capture a fresh `snapshot` first"
    )]
    StaleAriaRef { aria_ref: String },

    /// Named browser tab does not exist in the current session.
    #[error("[TabNotFound] managed browser tab `{tab_name}` is not open")]
    TabNotFound { tab_name: String },

    /// The browser did not confirm that a tab closed, so the tab stays managed.
    #[error(
        "[TabNotClosed] could not confirm that these browser tabs closed: {}. They are still listed by `tabs`, so `close` can be retried. Cause: {reason}",
        .tab_names.join(", ")
    )]
    TabNotClosed {
        tab_names: Vec<String>,
        reason: String,
    },

    /// CDP JSON-RPC server returned a protocol error payload.
    #[error("[CdpProtocol] CDP error (code={code:?}): {message}")]
    CdpProtocol { code: Option<i64>, message: String },

    /// WebSocket or CDP transport error.
    #[error("[CdpTransport] {0}")]
    CdpTransport(String),

    /// The connection ended during an operation. The browser may have carried it out.
    #[error("[ConnectionLost] {0}")]
    ConnectionLost(String),

    /// The browser did not accept the connection in time, so nothing was sent to it.
    #[error("[ConnectTimeout] no CDP connection to `{ws_url}` within {timeout_ms}ms")]
    ConnectTimeout { ws_url: String, timeout_ms: u64 },

    /// Operation exceeded its deadline.
    #[error("[Timeout] browser `{operation}` timed out after {timeout_ms}ms")]
    Timeout { operation: String, timeout_ms: u64 },

    /// Caller supplied malformed parameters or out-of-range coordinates.
    #[error("[InvalidArgument] {0}")]
    InvalidArgument(String),

    /// Cooperative cancellation triggered.
    #[error("[Cancelled] {0}")]
    Cancelled(String),
}

impl From<BrowserError> for SdkError {
    fn from(err: BrowserError) -> Self {
        match &err {
            BrowserError::SsrfBlocked { .. }
            | BrowserError::SchemeDenied { .. }
            | BrowserError::OriginNotGranted { .. }
            | BrowserError::RedirectOriginDenied { .. }
            | BrowserError::EvalCapabilityDenied { .. }
            | BrowserError::StorageStateCapabilityDenied { .. } => {
                SdkError::CapabilityDenied(err.to_string())
            }
            BrowserError::TabNotFound { .. } | BrowserError::StaleAriaRef { .. } => {
                SdkError::NotFound(err.to_string())
            }
            BrowserError::InvalidArgument(_) => SdkError::InvalidArgument(err.to_string()),
            BrowserError::Cancelled(_) => SdkError::Cancelled(err.to_string()),
            BrowserError::Timeout { .. } => SdkError::TimedOut(err.to_string()),
            BrowserError::ConnectionLost(_) => {
                SdkError::ConnectionLost(WireError::ConnectionClosed(err.to_string()))
            }
            BrowserError::TabNotClosed { .. }
            | BrowserError::CdpProtocol { .. }
            | BrowserError::CdpTransport(_)
            | BrowserError::ConnectTimeout { .. } => SdkError::Internal(err.to_string()),
        }
    }
}
