//! Display mode and configuration.

use std::{env, path::PathBuf};

use serde::{Deserialize, Serialize};

use crate::{
    browser::viewport::BrowserViewport, launcher::ManagedBrowserLaunchConfig,
    policy::BrowserSecurityPolicy,
};

/// Default CDP JSON-RPC command timeout (10 seconds).
pub const DEFAULT_CDP_TIMEOUT_MS: u64 = 10_000;

/// Default wait window for `Page.frameNavigated` / `Page.loadEventFired` events during navigation.
pub const DEFAULT_NAVIGATION_WAIT_MS: u64 = 2_000;

/// Environment variable specifying an external CDP WebSocket URL (optional when `auto_launch` is enabled).
pub const OMS_BROWSER_CDP_URL_ENV: &str = "OMS_BROWSER_CDP_URL";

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
    /// Automatically discover and spawn a managed local Chromium/Chrome/Edge instance on demand
    /// when no explicit external CDP WebSocket URL is connected.
    #[serde(default)]
    pub auto_launch: bool,
    /// Launch parameters used when `auto_launch` spawns a managed browser.
    #[serde(default)]
    pub launch_config: ManagedBrowserLaunchConfig,
    /// Workspace root directory confining local file uploads (`upload_file`), screenshot saves,
    /// HAR exports, and trace files (`CS-34`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_root: Option<PathBuf>,
    /// Dedicated confined directory for browser downloads (`None` falls back to `workspace_root`),
    /// created if it is missing. Only a browser that this tool started uses it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download_dir: Option<PathBuf>,
    /// Dedicated private directory (`0o700` dir / `0o600` files on Unix) outside `workspace_root`
    /// and outside any git repository for persisting raw `storage_state` session credentials.
    /// Created if it is missing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_state_dir: Option<PathBuf>,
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
            auto_launch: false,
            launch_config: ManagedBrowserLaunchConfig::default(),
            workspace_root: None,
            download_dir: None,
            storage_state_dir: None,
        }
    }
}

impl BrowserToolConfig {
    /// Create a configuration bound to an explicit `cdp_ws_url`.
    pub fn new(cdp_ws_url: impl Into<String>) -> Self {
        Self {
            cdp_ws_url: cdp_ws_url.into(),
            auto_launch: false,
            ..Self::default()
        }
    }

    /// Create a configuration that automatically discovers and launches a managed local browser
    /// without requiring `OMS_BROWSER_CDP_URL`.
    pub fn managed() -> Self {
        Self {
            cdp_ws_url: String::new(),
            auto_launch: true,
            ..Self::default()
        }
    }

    /// Build configuration from environment (`OMS_BROWSER_CDP_URL` when set, otherwise managed
    /// auto-launch).
    pub fn from_env() -> Self {
        match env::var(OMS_BROWSER_CDP_URL_ENV) {
            Ok(ws) if !ws.trim().is_empty() => Self::new(ws.trim().to_owned()),
            _ => Self::managed(),
        }
    }

    pub fn with_mode(mut self, mode: BrowserMode) -> Self {
        self.initial_mode = mode;
        self.launch_config.mode = mode;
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

    pub fn with_auto_launch(mut self, enabled: bool) -> Self {
        self.auto_launch = enabled;
        self
    }

    pub fn with_launch_config(mut self, config: ManagedBrowserLaunchConfig) -> Self {
        self.launch_config = config;
        self
    }

    pub fn with_workspace_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.workspace_root = Some(root.into());
        self
    }

    pub fn with_download_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.download_dir = Some(dir.into());
        self
    }

    pub fn with_storage_state_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.storage_state_dir = Some(dir.into());
        self
    }
}
