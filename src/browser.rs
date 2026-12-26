//! Instance-scoped `BrowserSupervisor` and `BrowserTool` / `BrowserEvaluateTool` (`oms_sdk::Tool`)
//! implementing pure-Rust CDP browser automation, managed browser auto-launch, ARIA snapshot ref
//! compilation & diffing, multimodal `ImageRef` screenshots, rich selectors/actions, telemetry,
//! emulation, tracing, a11y audits, `applyBrowserModeChange`, SSRF + `B5` redirect fencing, and
//! `BrowserEval` capability gating (RFC-0001 v5 §4.2, §4.3, §4.4 Slot 3, §6.2, B5).

mod config;
mod key_input;
mod request_guard;
mod supervisor;
mod tab;
mod tab_telemetry;
mod tool;
mod viewport;

pub use config::{
    BrowserMode, BrowserToolConfig, DEFAULT_CDP_TIMEOUT_MS, DEFAULT_NAVIGATION_WAIT_MS,
    OMS_BROWSER_CDP_URL_ENV,
};
pub use supervisor::{
    BrowserScreenshot, BrowserSupervisor, DEFAULT_WAIT_TIMEOUT_MS, DragTarget,
    MAX_EVAL_EXPRESSION_BYTES, MAX_WAIT_TIMEOUT_MS, ModeChangeOutcome, ScreenshotCaptureOptions,
    SelectOptionCriteria, WaitSelectorState, WaitTextOptions,
};
pub use tab::{DEFAULT_TAB_NAME, ManagedTabSummary};
pub use tool::{
    BROWSER_EVALUATE_TOOL_ID, BROWSER_TOOL_ID, BrowserEvaluateTool, BrowserTool, ImageBlobRecorder,
    MAX_EVAL_RESULT_BYTES,
};
pub use viewport::{
    BrowserViewport, COORDINATE_SAFE_VIEWPORT_HEIGHT, COORDINATE_SAFE_VIEWPORT_WIDTH,
};
