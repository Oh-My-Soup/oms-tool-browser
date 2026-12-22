//! `oms-tool-browser` — Pure-Rust Chrome `DevTools` Protocol (CDP) WebSocket + ARIA Snapshot +
//! Browser Relay store pack for OMS v2 (RFC-0001 v5 §4.2, §4.3, §4.4 Slot 3, §6.2, §7 Phase 3, B5).
//!
//! # Security Guarantees
//! - `#![forbid(unsafe_code)]` & zero process-global mutable statics (`BrowserSupervisor` is instance-scoped).
//! - Fail-closed SSRF & scheme filter rejecting `file://`, `chrome://`, `devtools://`, `javascript:`,
//!   unapproved `data:`, and cloud-metadata / link-local addresses (`169.254.169.254`, `100.100.100.200`,
//!   `metadata.google.internal`, `fd00:ec2::254`, `[fe80::]/10`, `0.0.0.0`) prior to `Page.navigate`.
//! - Every request of a tab is held back by the browser until it is checked (`B5`): navigations, each
//!   redirect, and subresources ([`SubresourceRule`]). A redirect of the page to an ungranted origin is
//!   never sent; it closes the CDP target and returns `RedirectOriginDenied`.
//! - Frames, workers and windows that a page creates start only once their requests are held back too.
//!   WebSocket and WebRTC connections are outside of what the browser can hold back.
//! - Every later page operation checks the document the main frame shows at that moment, so a page that
//!   leaves the allowed origins after loading is closed and none of its content is returned.
//! - Arbitrary JS execution (`evaluate`) is strictly gated behind `BrowserEval` (`browser-eval`,
//!   `SchedulingClass::Exec` + `ApprovalSeverity::High`).

#![forbid(unsafe_code)]

pub mod aria;
pub mod browser;
pub mod cdp;
pub mod error;
pub mod policy;

use std::sync::Arc;

pub use aria::{
    AriaElementBox, AriaRefTarget, AriaSnapshotOptions, CompiledAriaNode, CompiledAriaSnapshot,
    INTERACTIVE_ARIA_ROLES, RawCdpAxNode, RawCdpAxProperty, RawCdpAxValue, compile_aria_snapshot,
    is_interactive_aria_role, parse_aria_ref_selector,
};
pub use browser::{
    BROWSER_EVALUATE_TOOL_ID, BROWSER_TOOL_ID, BrowserEvaluateTool, BrowserMode, BrowserScreenshot,
    BrowserSupervisor, BrowserTool, BrowserToolConfig, BrowserViewport,
    COORDINATE_SAFE_VIEWPORT_HEIGHT, COORDINATE_SAFE_VIEWPORT_WIDTH, DEFAULT_CDP_TIMEOUT_MS,
    DEFAULT_NAVIGATION_WAIT_MS, DEFAULT_TAB_NAME, ManagedTabSummary, ModeChangeOutcome,
};
pub use cdp::{
    CdpClient, CdpEvalResult, CdpEvent, CdpRemoteObject, CdpTargetInfo, DispatchKeyEventParams,
    DispatchMouseEventParams, VerifiedNavigation, ViewportClip,
};
pub use error::BrowserError;
use oms_contracts::{ConnectionEpoch, ContractSlot, TrustClass};
pub use oms_sdk::Tool as ToolExecutor;
use oms_sdk::{RpcToolServer, SdkError, default_handshake_info};
use oms_wire::{WireLimits, proto::HandshakeInfo};
pub use policy::{
    BROWSER_EVAL_CAPABILITY_HANDLE, BROWSER_NAV_CAPABILITY_HANDLE, BrowserActionAuthority,
    BrowserActionKind, BrowserCapability, BrowserSecurityPolicy, GrantRule, NormalizedOrigin,
    SubresourceRule, classify_browser_action, is_loopback_relay_url, validate_navigation_url,
    validate_navigation_url_with_options,
};
use tokio::sync::Mutex;

/// Canonical OMS module identifier advertised in `oms-module.toml` and RPC `Hello`.
pub const MODULE_ID: &str = "oms/tool-browser";

/// Canonical OMS publisher identifier advertised in `oms-module.toml`.
pub const PUBLISHER_ID: &str = "oms-dev";

/// Semantic package version of `oms-tool-browser`.
pub const MODULE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Embedded `oms-module.toml` manifest for this tool module.
pub fn module_manifest_toml() -> &'static str {
    include_str!("../oms-module.toml")
}

/// Build the RPC [`HandshakeInfo`] advertised by `oms-tool-browser`.
pub fn handshake_info(limits: &WireLimits) -> HandshakeInfo {
    default_handshake_info(
        MODULE_ID,
        MODULE_VERSION,
        TrustClass::ConfinedNative,
        &[ContractSlot::Tool],
        limits,
    )
}

/// Build a ready-to-serve [`RpcToolServer`] hosting [`BrowserTool`] and [`BrowserEvaluateTool`]
/// sharing a single instance-scoped [`BrowserSupervisor`].
pub fn build_rpc_server(config: BrowserToolConfig) -> RpcToolServer {
    let limits = WireLimits::default();
    let default_ws = config.cdp_ws_url.clone();
    let supervisor = Arc::new(Mutex::new(BrowserSupervisor::new(config)));
    let browser_tool = BrowserTool::from_supervisor(Arc::clone(&supervisor), default_ws);
    let eval_tool = BrowserEvaluateTool::new(supervisor);

    RpcToolServer::new(handshake_info(&limits))
        .with_limits(limits)
        .with_tool(Arc::new(browser_tool))
        .with_tool(Arc::new(eval_tool))
}

/// Serve the confined Protobuf stdio RPC loop for `oms-tool-browser`.
pub async fn serve_tool_stdio(
    config: BrowserToolConfig,
    connection_epoch: ConnectionEpoch,
) -> Result<(), SdkError> {
    build_rpc_server(config).serve_stdio(connection_epoch).await
}
