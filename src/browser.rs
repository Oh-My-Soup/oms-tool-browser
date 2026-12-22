//! Instance-scoped `BrowserSupervisor` and `BrowserTool` / `BrowserEvaluateTool` (`oms_sdk::Tool`)
//! implementing pure-Rust CDP browser automation, ARIA snapshot ref compilation, coordinate-safe
//! `1280x896` screenshots, `applyBrowserModeChange`, SSRF + `B5` redirect fencing, and
//! `BrowserEval` capability gating (RFC-0001 v5 §4.2, §4.3, §4.4 Slot 3, §6.2, B5).

mod config;
mod key_input;
mod request_guard;
mod supervisor;
mod tab;
mod tool;
mod viewport;

pub use config::{
    BrowserMode, BrowserToolConfig, DEFAULT_CDP_TIMEOUT_MS, DEFAULT_NAVIGATION_WAIT_MS,
};
pub use supervisor::{BrowserScreenshot, BrowserSupervisor, ModeChangeOutcome};
pub use tab::{DEFAULT_TAB_NAME, ManagedTabSummary};
pub use tool::{BROWSER_EVALUATE_TOOL_ID, BROWSER_TOOL_ID, BrowserEvaluateTool, BrowserTool};
pub use viewport::{
    BrowserViewport, COORDINATE_SAFE_VIEWPORT_HEIGHT, COORDINATE_SAFE_VIEWPORT_WIDTH,
};
