//! `oms-tool-browser` — Pure-Rust Chrome `DevTools` Protocol (CDP) WebSocket + Managed Browser
//! Auto-Launch + ARIA Snapshot & Diffing + Multimodal `ImageRef` Screenshots + Browser Relay store
//! pack for OMS v2 (RFC-0001 v5 §4.2, §4.3, §4.4 Slot 3, §6.2, B5).
//!
//! # Security Guarantees
//! - `#![forbid(unsafe_code)]` & zero process-global mutable statics (`BrowserSupervisor` is instance-scoped).
//! - Managed browser launches bind exclusively to loopback (`127.0.0.1` + ephemeral port `0`) with
//!   an isolated temporary `--user-data-dir` and automatic kill-on-drop.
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
//! - Arbitrary JS execution (`evaluate` / `browser_evaluate`) is strictly gated behind `BrowserEval`
//!   (`browser-eval`, `SchedulingClass::Exec` + `ApprovalSeverity::High`, `R13`) with bounded result
//!   serialization (`CS-37`).
//! - File uploads, screenshot saves, HAR/trace exports, and browser downloads are strictly confined
//!   inside configured workspace/download roots (`CS-34`), and need an `FsRead` or `FsWrite` right
//!   for the workspace files they name. Sensitive cookie/header values are redacted in `Debug`,
//!   `Display`, logs, and HAR exports (`CS-54`, `CS-56`).

#![forbid(unsafe_code)]

pub mod a11y;
pub mod aria;
pub mod aria_diff;
pub mod browser;
pub mod cdp;
pub mod emulation;
pub mod error;
pub mod launcher;
pub mod path_confinement;
pub mod policy;
pub mod screenshot;
pub mod selectors;
pub mod storage;
pub mod telemetry;

use std::sync::Arc;

pub use a11y::{
    A11yAuditCounts, A11yAuditReport, A11yFinding, A11yNodeSample, A11ySeverity, DomA11ySupplement,
    MAX_A11Y_NODES_PER_FINDING, run_aria_a11y_audit,
};
pub use aria::{
    AriaElementBox, AriaRefTarget, AriaSnapshotOptions, CompiledAriaNode, CompiledAriaSnapshot,
    INTERACTIVE_ARIA_ROLES, RawCdpAxNode, RawCdpAxProperty, RawCdpAxValue, compile_aria_snapshot,
    is_interactive_aria_role, parse_aria_ref_selector,
};
pub use aria_diff::{
    AriaSnapshotBaseline, AriaSnapshotDiffResult, MAX_SNAPSHOT_BASELINES,
    aria_snapshot_baseline_key, compute_unified_snapshot_delta, diff_aria_snapshot,
};
pub use browser::{
    BROWSER_EVALUATE_TOOL_ID, BROWSER_TOOL_ID, BrowserEvaluateTool, BrowserMode, BrowserScreenshot,
    BrowserSupervisor, BrowserTool, BrowserToolConfig, BrowserViewport,
    COORDINATE_SAFE_VIEWPORT_HEIGHT, COORDINATE_SAFE_VIEWPORT_WIDTH, DEFAULT_CDP_TIMEOUT_MS,
    DEFAULT_NAVIGATION_WAIT_MS, DEFAULT_TAB_NAME, DEFAULT_WAIT_TIMEOUT_MS, DragTarget,
    ImageBlobRecorder, MAX_EVAL_EXPRESSION_BYTES, MAX_EVAL_RESULT_BYTES, MAX_WAIT_TIMEOUT_MS,
    ManagedTabSummary, ModeChangeOutcome, OMS_BROWSER_CDP_URL_ENV, ScreenshotCaptureOptions,
    SelectOptionCriteria, WaitSelectorState, WaitTextOptions,
};
pub use cdp::{
    CdpClient, CdpEvalResult, CdpEvent, CdpRemoteObject, CdpTargetInfo, DispatchKeyEventParams,
    DispatchMouseEventParams, VerifiedNavigation, ViewportClip,
};
pub use emulation::{
    BUILTIN_DEVICE_PRESETS, DevicePreset, EmulationOptions, GeolocationOverride,
    known_device_preset_names, lookup_device_preset,
};
pub use error::BrowserError;
pub use launcher::{
    BrowserDiscoveryConfig, BrowserExecutableKind, BrowserPlatform,
    DEFAULT_LAUNCH_STARTUP_TIMEOUT_MS, DiscoveredBrowser, DiscoverySource, MAX_EXTRA_LAUNCH_ARGS,
    MAX_LAUNCH_STARTUP_TIMEOUT_MS, MAX_STARTUP_STDERR_BYTES, ManagedBrowserLaunchConfig,
    ManagedBrowserLauncher, build_managed_launch_args, classify_browser_executable,
    discover_browser_candidates, discover_browser_executable, discover_browser_executable_with,
    is_executable_file, parse_devtools_active_port, parse_devtools_listening_ws_url,
    validate_loopback_ws_url,
};
use oms_contracts::{ConnectionEpoch, ContractSlot, TrustClass};
pub use oms_sdk::Tool as ToolExecutor;
use oms_sdk::{RpcToolServer, SdkError, default_handshake_info};
use oms_wire::{WireLimits, proto::HandshakeInfo};
pub use path_confinement::{
    MAX_CONFINED_WRITE_BYTES, MAX_DOWNLOAD_FILENAME_LEN, MAX_UPLOAD_FILES,
    canonicalize_confinement_root, read_confined_bytes_bounded, resolve_confined_directory,
    resolve_confined_existing_file, resolve_confined_upload_files, resolve_confined_write_path,
    sanitize_download_filename, validate_private_storage_root, write_confined_bytes,
    write_confined_private_bytes,
};
pub use policy::{
    BROWSER_EVAL_CAPABILITY_HANDLE, BROWSER_NAV_CAPABILITY_HANDLE,
    BROWSER_STORAGE_STATE_EXPORT_OPERATION, BROWSER_STORAGE_STATE_IMPORT_OPERATION,
    BROWSER_STORAGE_STATE_SECRET_HANDLE, BrowserActionAuthority, BrowserActionKind,
    BrowserCapability, BrowserSecurityPolicy, GrantRule, NormalizedOrigin, SubresourceRule,
    classify_browser_action, is_loopback_relay_url, validate_navigation_url,
    validate_navigation_url_with_options,
};
pub use screenshot::{
    ImageDimensions, MAX_DIFF_SCOPES_PER_TAB, MAX_SCREENSHOT_BYTES, ScreenshotDiffBaseline,
    ScreenshotDiffResult, ScreenshotImageRef, diff_screenshot_bytes, parse_image_dimensions,
};
pub use selectors::{BrowserSelector, MAX_IFRAME_DEPTH, MAX_SELECTOR_LEN, parse_browser_selector};
pub use storage::{
    BrowserCookie, BrowserStorageState, MAX_COOKIES_PER_CALL, MAX_STORAGE_ENTRIES_PER_AREA,
    MAX_STORAGE_ORIGINS, MAX_STORAGE_STATE_FILE_BYTES, MAX_STORAGE_VALUE_BYTES, OriginStorageState,
    RedactedBrowserCookie, StorageEntry, is_sensitive_cookie_name, redact_cookies_for_log,
    validate_cookies_for_policy, validate_storage_state_for_policy,
};
pub use telemetry::{
    ConsoleEntry, ConsoleLevel, ConsoleQuery, ConsoleRingBuffer, ConsoleSnapshot,
    DEFAULT_CONSOLE_RING_CAPACITY, DEFAULT_NETWORK_RING_CAPACITY, DialogPolicy, DialogState,
    DialogTracker, DownloadState, DownloadTracker, MAX_CONSOLE_RING_CAPACITY,
    MAX_CONSOLE_TEXT_BYTES, MAX_HAR_ENTRIES, MAX_NETWORK_RING_CAPACITY, MAX_TRACE_BYTES,
    MAX_TRACE_EVENTS, MAX_TRACKED_DOWNLOADS, NetworkEntry, NetworkQuery, NetworkRingBuffer,
    NetworkSnapshot, REDACTED_VALUE, TraceCollector, TraceStopReport, TrackedDownload,
    is_sensitive_header_name, is_sensitive_query_param, redact_sensitive_headers,
    redact_sensitive_url,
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
