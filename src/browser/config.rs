//! Display mode and configuration.

use serde::{Deserialize, Serialize};

use crate::{browser::viewport::BrowserViewport, policy::BrowserSecurityPolicy};

/// Default CDP JSON-RPC command timeout (10 seconds).
pub const DEFAULT_CDP_TIMEOUT_MS: u64 = 10_000;

/// Default wait window for `Page.frameNavigated` / `Page.loadEventFired` events during navigation.
pub const DEFAULT_NAVIGATION_WAIT_MS: u64 = 2_000;

/// Browser display mode (`headless | visible`, matching upstream `applyBrowserModeChange`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BrowserMode {
    #[default]
    Headless,
    Visible,
}

impl BrowserMode {
    pub fn is_headless(self) -> bool {
        matches!(self, Self::Headless)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Headless => "headless",
            Self::Visible => "visible",
        }
    }
}

/// Configuration for [`BrowserSupervisor`](super::BrowserSupervisor) and [`BrowserTool`](super::BrowserTool).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BrowserToolConfig {
    /// Default CDP WebSocket endpoint (e.g., `ws://127.0.0.1:9222/devtools/browser` or local relay).
    pub cdp_ws_url: String,
    /// Initial browser display mode (`headless` or `visible`).
    pub initial_mode: BrowserMode,
    /// Default coordinate-safe viewport (`1280x896`).
    pub default_viewport: BrowserViewport,
    /// Per-command CDP JSON-RPC timeout in milliseconds.
    pub command_timeout_ms: u64,
    /// Navigation lifecycle wait window in milliseconds.
    pub navigation_wait_ms: u64,
    /// SSRF, origin allowlist, redirect policy, and `BrowserEval` capability rules.
    pub policy: BrowserSecurityPolicy,
    /// Whether callers may connect to loopback CDP relay URLs supplied at `open` time.
    pub allow_loopback_relay_override: bool,
}

impl Default for BrowserToolConfig {
    fn default() -> Self {
        Self {
            cdp_ws_url: "ws://127.0.0.1:9222/devtools/browser".to_owned(),
            initial_mode: BrowserMode::Headless,
            default_viewport: BrowserViewport::coordinate_safe(),
            command_timeout_ms: DEFAULT_CDP_TIMEOUT_MS,
            navigation_wait_ms: DEFAULT_NAVIGATION_WAIT_MS,
            policy: BrowserSecurityPolicy::default(),
            allow_loopback_relay_override: true,
        }
    }
}

impl BrowserToolConfig {
    /// Create a configuration bound to `cdp_ws_url`.
    pub fn new(cdp_ws_url: impl Into<String>) -> Self {
        Self {
            cdp_ws_url: cdp_ws_url.into(),
            ..Self::default()
        }
    }

    pub fn with_mode(mut self, mode: BrowserMode) -> Self {
        self.initial_mode = mode;
        self
    }

    pub fn with_policy(mut self, policy: BrowserSecurityPolicy) -> Self {
        self.policy = policy;
        self
    }

    pub fn with_command_timeout_ms(mut self, ms: u64) -> Self {
        self.command_timeout_ms = ms.max(50);
        self
    }

    pub fn with_navigation_wait_ms(mut self, ms: u64) -> Self {
        self.navigation_wait_ms = ms.max(20);
        self
    }
}
