//! Managed headless/headed Chromium/Chrome/Edge browser launcher (RFC-0002 `CS-19`,
//! `CS-34`, `CS-37`, `CS-54`).
//!
//! Eliminates mandatory `OMS_BROWSER_CDP_URL` by locating an installed Chromium-family browser
//! (`CHROME_PATH`, `PATH`, or standard Linux/macOS/Windows paths), spawning it via
//! [`oms_confinement::spawn_clean_env`] as an isolated [`oms_confinement::ProcessTree`] with an
//! isolated temporary `--user-data-dir` and loopback-only `--remote-debugging-port=0`, verifying
//! the reported WebSocket endpoint is strictly loopback, and automatically killing the entire
//! browser process tree and removing its temporary profile directory on shutdown or drop.
//!
//! # RFC-0002 `CS-19` Justification
//! - Managed browser spawning uses [`oms_confinement::spawn_clean_env`] (`env_clear()` + minimal
//!   non-secret system/display allowlist + whole-tree termination via `ProcessTree`) rather than
//!   [`oms_confinement::spawn_confined`] because Chromium operates its own multi-process sandbox
//!   (Linux user/PID namespaces + seccomp-BPF, macOS Seatbelt, Windows `AppContainer`) that
//!   conflicts with an outer `spawn_confined` wrapper.
//! - Ephemeral OS temp profile directories (`create_isolated_user_data_dir` /
//!   `cleanup_isolated_user_data_dir`) live outside the user workspace solely to back Chromium's
//!   `--user-data-dir` flag with `0o700` Unix permissions and deterministic cleanup on drop.
//! - Reading `DevToolsActivePort` from the profile directory routes through
//!   [`oms_platform_fs_safe::ConfinedRoot::read_file_bounded`].

mod discovery;
mod startup;

use std::{
    env, fmt, fs, io,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use oms_confinement::{
    CHILD_LOCALE, ProcessTree, StdioConfig, StdioMode, default_search_path, spawn_clean_env,
};
use serde::{Deserialize, Serialize};
use tokio::time::{sleep, timeout};
use url::Url;

pub use self::discovery::{
    BrowserDiscoveryConfig, BrowserExecutableKind, BrowserPlatform, DiscoveredBrowser,
    DiscoverySource, classify_browser_executable, discover_browser_candidates,
    discover_browser_executable, discover_browser_executable_with, is_executable_file,
};
use self::startup::await_devtools_ws_url;
use crate::{
    browser::{BrowserMode, BrowserViewport},
    error::BrowserError,
    policy::is_loopback_relay_url,
};

/// Default startup timeout awaiting the CDP `DevTools listening on ws://...` announcement.
pub const DEFAULT_LAUNCH_STARTUP_TIMEOUT_MS: u64 = 15_000;

/// Hard upper bound on managed browser launch startup wait (`CS-37`).
pub const MAX_LAUNCH_STARTUP_TIMEOUT_MS: u64 = 60_000;

/// Maximum stderr bytes retained while awaiting the CDP startup banner (`CS-37`).
pub const MAX_STARTUP_STDERR_BYTES: usize = 256 * 1024;

/// Maximum bytes buffered for any single stderr line during startup (`CS-37`).
pub(super) const MAX_STARTUP_STDERR_LINE_BYTES: usize = 16 * 1024;

/// Maximum bytes read from `DevToolsActivePort` (`CS-37`).
pub(super) const MAX_ACTIVE_PORT_FILE_BYTES: usize = 4 * 1024;

/// Bounded spawn retries when Linux temporarily returns `ETXTBSY` during concurrent fork+write.
const MAX_BUSY_SPAWN_ATTEMPTS: u8 = 5;

/// Maximum extra launch arguments accepted from configuration (`CS-37`).
pub const MAX_EXTRA_LAUNCH_ARGS: usize = 64;

/// Non-secret host display/runtime variables forwarded to a clean-env managed browser process.
const SAFE_BROWSER_ENV_VARS: &[&str] = &[
    "HOME",
    "TMPDIR",
    "TEMP",
    "TMP",
    "XDG_RUNTIME_DIR",
    "XDG_CONFIG_HOME",
    "XDG_CACHE_HOME",
    "DISPLAY",
    "WAYLAND_DISPLAY",
    "XAUTHORITY",
    "DBUS_SESSION_BUS_ADDRESS",
];

/// Process-local monotonic counter ensuring unique isolated temp user-data directories.
static LAUNCH_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

/// Launch configuration for [`ManagedBrowserLauncher`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ManagedBrowserLaunchConfig {
    /// Explicit Chromium/Chrome/Edge binary path (`None` triggers auto-discovery).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executable_path: Option<PathBuf>,
    /// Launch display mode (`headless` or `visible`).
    #[serde(default)]
    pub mode: BrowserMode,
    /// Initial window dimensions derived from viewport.
    #[serde(default)]
    pub viewport: BrowserViewport,
    /// Remote debugging TCP port (`0` selects an ephemeral OS port on `127.0.0.1`).
    #[serde(default)]
    pub remote_debugging_port: u16,
    /// Additional vetted Chromium CLI flags (cannot override debugging address/port or user-data-dir).
    #[serde(default)]
    pub extra_args: Vec<String>,
    /// Parent directory for isolated temporary `user-data-dir` profiles (`None` uses OS temp dir).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_data_dir_root: Option<PathBuf>,
    /// Maximum milliseconds to wait for CDP WebSocket readiness.
    #[serde(default = "default_startup_timeout_ms")]
    pub startup_timeout_ms: u64,
    /// Pass `--ignore-certificate-errors` when explicitly configured for local testing.
    #[serde(default)]
    pub ignore_https_errors: bool,
    /// Pass `--no-sandbox` when running inside unprivileged containers without user namespaces.
    #[serde(default)]
    pub disable_sandbox: bool,
}

const fn default_startup_timeout_ms() -> u64 {
    DEFAULT_LAUNCH_STARTUP_TIMEOUT_MS
}

impl Default for ManagedBrowserLaunchConfig {
    fn default() -> Self {
        Self {
            executable_path: None,
            mode: BrowserMode::Headless,
            viewport: BrowserViewport::coordinate_safe(),
            remote_debugging_port: 0,
            extra_args: Vec::new(),
            user_data_dir_root: None,
            startup_timeout_ms: DEFAULT_LAUNCH_STARTUP_TIMEOUT_MS,
            ignore_https_errors: false,
            disable_sandbox: false,
        }
    }
}

impl ManagedBrowserLaunchConfig {
    pub fn with_executable_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.executable_path = Some(path.into());
        self
    }

    pub fn with_mode(mut self, mode: BrowserMode) -> Self {
        self.mode = mode;
        self
    }

    pub fn with_viewport(mut self, viewport: BrowserViewport) -> Self {
        self.viewport = viewport.clamp_coordinate_safe();
        self
    }

    pub fn with_extra_args(mut self, args: Vec<String>) -> Self {
        self.extra_args = args;
        self
    }

    pub fn with_user_data_dir_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.user_data_dir_root = Some(root.into());
        self
    }

    pub fn with_startup_timeout_ms(mut self, ms: u64) -> Self {
        self.startup_timeout_ms = ms.clamp(100, MAX_LAUNCH_STARTUP_TIMEOUT_MS);
        self
    }

    pub fn with_ignore_https_errors(mut self, ignore: bool) -> Self {
        self.ignore_https_errors = ignore;
        self
    }

    pub fn with_disable_sandbox(mut self, disable: bool) -> Self {
        self.disable_sandbox = disable;
        self
    }
}

/// Validate that a Chromium launch argument does not contain control characters or
/// leading/trailing whitespace and does not attempt to escape loopback CDP binding or isolated
/// profile confinement (`CS-34`), blocking `--`, `-`, and Windows `/` switch prefixes accepted by
/// Chromium's `base::CommandLine`.
fn validate_extra_launch_arg(arg: &str) -> Result<&str, BrowserError> {
    if arg.is_empty()
        || arg.bytes().any(|byte| byte < 0x20 || byte == 0x7F)
        || arg.chars().any(char::is_control)
    {
        return Err(BrowserError::InvalidArgument(
            "managed browser launch arguments must be non-empty and free of control characters"
                .to_owned(),
        ));
    }
    let trimmed = arg.trim();
    if trimmed.is_empty() || trimmed != arg {
        return Err(BrowserError::InvalidArgument(
            "managed browser launch arguments must not have leading or trailing whitespace"
                .to_owned(),
        ));
    }
    let lower = trimmed.to_ascii_lowercase();
    let switch_body = lower
        .strip_prefix("--")
        .or_else(|| lower.strip_prefix('-'))
        .or_else(|| lower.strip_prefix('/'));
    if let Some(body) = switch_body {
        let switch_name = body.split(['=', ':']).next().unwrap_or_default();
        let forbidden_switches = [
            "remote-debugging-address",
            "remote-debugging-port",
            "remote-debugging-pipe",
            "remote-allow-origins",
            "user-data-dir",
        ];
        if forbidden_switches.contains(&switch_name) {
            return Err(BrowserError::InvalidArgument(format!(
                "extra browser launch arg `{trimmed}` cannot override loopback debugging or isolated profile settings"
            )));
        }
    }
    Ok(trimmed)
}

/// Build the deterministic Chromium command-line argument vector for a managed launch.
pub fn build_managed_launch_args(
    config: &ManagedBrowserLaunchConfig,
    user_data_dir: &Path,
) -> Result<Vec<String>, BrowserError> {
    if config.extra_args.len() > MAX_EXTRA_LAUNCH_ARGS {
        return Err(BrowserError::InvalidArgument(format!(
            "managed browser extra_args count ({}) exceeds max {MAX_EXTRA_LAUNCH_ARGS}",
            config.extra_args.len()
        )));
    }
    let mut validated_extra_args = Vec::with_capacity(config.extra_args.len());
    for extra in &config.extra_args {
        validated_extra_args.push(validate_extra_launch_arg(extra)?.to_owned());
    }

    let safe_viewport = config.viewport.clamp_coordinate_safe();
    let mut args = vec![
        "--remote-debugging-address=127.0.0.1".to_owned(),
        format!("--remote-debugging-port={}", config.remote_debugging_port),
        format!("--user-data-dir={}", user_data_dir.display()),
        "--no-first-run".to_owned(),
        "--no-default-browser-check".to_owned(),
        "--disable-background-networking".to_owned(),
        "--disable-sync".to_owned(),
        "--disable-translate".to_owned(),
        "--disable-default-apps".to_owned(),
        "--disable-extensions".to_owned(),
        "--disable-component-extensions-with-background-pages".to_owned(),
        "--disable-popup-blocking".to_owned(),
        "--disable-blink-features=AutomationControlled".to_owned(),
        "--metrics-recording-only".to_owned(),
        "--mute-audio".to_owned(),
        format!(
            "--window-size={},{}",
            safe_viewport.width, safe_viewport.height
        ),
    ];

    if config.mode.is_headless() {
        args.push("--headless=new".to_owned());
        args.push("--hide-scrollbars".to_owned());
    }
    if config.ignore_https_errors {
        args.push("--ignore-certificate-errors".to_owned());
    }
    if config.disable_sandbox {
        args.push("--no-sandbox".to_owned());
    }
    args.extend(validated_extra_args);
    args.push("about:blank".to_owned());
    Ok(args)
}

/// Verify that a reported CDP WebSocket URL uses `ws://` or `wss://` on a strictly loopback host
/// with an explicit non-zero port and no userinfo (`CS-34`).
pub fn validate_loopback_ws_url(ws_url: &str) -> Result<String, BrowserError> {
    let trimmed = ws_url.trim();
    let parsed = Url::parse(trimmed).map_err(|error| {
        BrowserError::CdpTransport(format!("malformed CDP WebSocket URL `{trimmed}`: {error}"))
    })?;
    let scheme = parsed.scheme().to_ascii_lowercase();
    if scheme != "ws" && scheme != "wss" {
        return Err(BrowserError::SsrfBlocked {
            url: trimmed.to_owned(),
            reason: format!("managed CDP endpoint must use ws:// or wss://, got `{scheme}`"),
        });
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(BrowserError::SsrfBlocked {
            url: trimmed.to_owned(),
            reason: "managed CDP WebSocket URL must not contain userinfo".to_owned(),
        });
    }
    if !is_loopback_relay_url(trimmed) {
        return Err(BrowserError::SsrfBlocked {
            url: trimmed.to_owned(),
            reason: "managed CDP WebSocket endpoint must bind exclusively to loopback".to_owned(),
        });
    }
    let Some(port) = parsed.port() else {
        return Err(BrowserError::CdpTransport(format!(
            "managed CDP WebSocket URL `{trimmed}` must specify a non-zero port"
        )));
    };
    if port == 0 {
        return Err(BrowserError::CdpTransport(format!(
            "managed CDP WebSocket URL `{trimmed}` reported port 0"
        )));
    }
    Ok(trimmed.to_owned())
}

/// Extract a CDP WebSocket URL from a Chromium stderr line (`DevTools listening on ws://...`).
pub fn parse_devtools_listening_ws_url(line: &str) -> Option<String> {
    let marker = "DevTools listening on ";
    let start = line.find(marker)?;
    let rest = line.get(start.saturating_add(marker.len())..)?.trim();
    let token = rest.split_whitespace().next()?;
    validate_loopback_ws_url(token).ok()
}

/// Parse Chromium's `<user-data-dir>/DevToolsActivePort` file into a loopback WebSocket URL.
pub fn parse_devtools_active_port(content: &str) -> Option<String> {
    let mut lines = content
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty());
    let port: u16 = lines.next()?.parse().ok()?;
    if port == 0 {
        return None;
    }
    let path = lines.next()?;
    if !path.starts_with('/') {
        return None;
    }
    let candidate = format!("ws://127.0.0.1:{port}{path}");
    validate_loopback_ws_url(&candidate).ok()
}

fn build_clean_browser_env() -> Vec<(String, String)> {
    let mut env_pairs = vec![
        ("PATH".to_owned(), default_search_path()),
        ("LANG".to_owned(), CHILD_LOCALE.to_owned()),
    ];
    for name in SAFE_BROWSER_ENV_VARS {
        if let Ok(value) = env::var(name) {
            if !value.is_empty() {
                env_pairs.push(((*name).to_owned(), value));
            }
        }
    }
    env_pairs
}

/// Create a unique private temporary directory outside the workspace for Chromium's
/// `--user-data-dir` profile (`CS-19`: ephemeral OS temp profile owned strictly by this launcher).
fn create_isolated_user_data_dir(base_root: Option<&Path>) -> Result<PathBuf, BrowserError> {
    let parent = base_root.map_or_else(env::temp_dir, Path::to_path_buf);
    fs::create_dir_all(&parent).map_err(|error| {
        BrowserError::CdpTransport(format!(
            "failed preparing managed browser profile parent `{}`: {error}",
            parent.display()
        ))
    })?;

    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |dur| dur.as_nanos());
    for _ in 0..32u8 {
        let seq = LAUNCH_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = parent.join(format!("oms-browser-profile-{pid}-{seq}-{nanos}"));
        match fs::create_dir(&dir) {
            Ok(()) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt as _;
                    drop(fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)));
                }
                return Ok(dir);
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(err) => {
                return Err(BrowserError::CdpTransport(format!(
                    "failed creating isolated browser user-data-dir `{}`: {err}",
                    dir.display()
                )));
            }
        }
    }
    Err(BrowserError::CdpTransport(
        "exhausted retries creating isolated browser user-data-dir".to_owned(),
    ))
}

/// Remove the launcher-owned temporary `--user-data-dir` (`CS-19`).
fn cleanup_isolated_user_data_dir(dir: &Path) {
    drop(fs::remove_dir_all(dir));
}

/// Running managed Chromium/Chrome/Edge process tree with isolated profile and automatic
/// kill-on-drop.
pub struct ManagedBrowserLauncher {
    executable_path: PathBuf,
    mode: BrowserMode,
    ws_url: String,
    user_data_dir: PathBuf,
    child: Option<ProcessTree>,
}

impl fmt::Debug for ManagedBrowserLauncher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ManagedBrowserLauncher")
            .field("executable_path", &self.executable_path)
            .field("mode", &self.mode)
            .field("ws_url", &self.ws_url)
            .field("pid", &self.pid())
            .finish_non_exhaustive()
    }
}

impl ManagedBrowserLauncher {
    /// Build launch arguments without spawning (for inspection and deterministic tests).
    pub fn build_launch_args(
        config: &ManagedBrowserLaunchConfig,
        user_data_dir: &Path,
    ) -> Result<Vec<String>, BrowserError> {
        build_managed_launch_args(config, user_data_dir)
    }

    /// Launch a managed Chromium-family browser in its own [`ProcessTree`] via
    /// [`oms_confinement::spawn_clean_env`] with an isolated temporary user-data-dir and
    /// loopback-only CDP WebSocket binding.
    pub async fn launch(config: ManagedBrowserLaunchConfig) -> Result<Self, BrowserError> {
        let executable_path = if let Some(explicit) = &config.executable_path {
            if !is_executable_file(explicit) {
                return Err(BrowserError::InvalidArgument(format!(
                    "configured browser executable `{}` does not exist or is not executable",
                    explicit.display()
                )));
            }
            explicit.clone()
        } else {
            let discovery = BrowserDiscoveryConfig::from_env();
            discover_browser_executable(&discovery)
                .map(|found| found.path)
                .ok_or_else(|| {
                    BrowserError::CdpTransport(
                        "no Chromium, Chrome, or Edge executable found; install Chromium/Chrome or set CHROME_PATH / --cdp-ws-url"
                            .to_owned(),
                    )
                })?
        };

        let user_data_dir = create_isolated_user_data_dir(config.user_data_dir_root.as_deref())?;
        let launch_args = match build_managed_launch_args(&config, &user_data_dir) {
            Ok(args) => args,
            Err(error) => {
                cleanup_isolated_user_data_dir(&user_data_dir);
                return Err(error);
            }
        };

        let browser_env = build_clean_browser_env();
        let mut child =
            match spawn_managed_child(&executable_path, &launch_args, &browser_env).await {
                Ok(tree) => tree,
                Err(error) => {
                    cleanup_isolated_user_data_dir(&user_data_dir);
                    return Err(BrowserError::CdpTransport(format!(
                        "failed spawning managed browser `{}`: {error}",
                        executable_path.display()
                    )));
                }
            };

        let startup_timeout = Duration::from_millis(
            config
                .startup_timeout_ms
                .clamp(100, MAX_LAUNCH_STARTUP_TIMEOUT_MS),
        );
        let ws_result = await_devtools_ws_url(&mut child, &user_data_dir, startup_timeout).await;
        match ws_result {
            Ok(ws_url) => Ok(Self {
                executable_path,
                mode: config.mode,
                ws_url,
                user_data_dir,
                child: Some(child),
            }),
            Err(error) => {
                drop(child.start_kill());
                drop(timeout(Duration::from_secs(2), child.wait()).await);
                cleanup_isolated_user_data_dir(&user_data_dir);
                Err(error)
            }
        }
    }

    /// Loopback CDP WebSocket URL exposed by this managed browser instance.
    pub fn ws_url(&self) -> &str {
        &self.ws_url
    }

    /// Isolated temporary `--user-data-dir` owned by this managed browser instance.
    pub fn user_data_dir(&self) -> &Path {
        &self.user_data_dir
    }

    /// Resolved executable path that was spawned.
    pub fn executable_path(&self) -> &Path {
        &self.executable_path
    }

    /// Display mode (`headless` or `visible`) this managed browser was launched with.
    pub const fn mode(&self) -> BrowserMode {
        self.mode
    }

    /// Child process ID when still running.
    pub fn pid(&self) -> Option<u32> {
        self.child.as_ref().and_then(ProcessTree::id)
    }

    /// Whether the managed browser process is still alive.
    pub fn is_running(&mut self) -> bool {
        let Some(child) = self.child.as_mut() else {
            return false;
        };
        matches!(child.try_wait(), Ok(None))
    }

    /// Gracefully kill the managed browser process tree, await exit, and remove its temp profile.
    pub async fn shutdown(&mut self) -> Result<(), BrowserError> {
        if let Some(mut child) = self.child.take() {
            drop(child.start_kill());
            drop(timeout(Duration::from_secs(3), child.wait()).await);
        }
        cleanup_isolated_user_data_dir(&self.user_data_dir);
        Ok(())
    }
}

impl Drop for ManagedBrowserLauncher {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            drop(child.start_kill());
            // Best-effort brief reap so Windows releases handles inside `user_data_dir`.
            for _ in 0..10u8 {
                if matches!(child.try_wait(), Ok(Some(_)) | Err(_)) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        cleanup_isolated_user_data_dir(&self.user_data_dir);
    }
}

async fn spawn_managed_child(
    executable_path: &Path,
    launch_args: &[String],
    browser_env: &[(String, String)],
) -> io::Result<ProcessTree> {
    let mut attempt = 0u8;
    loop {
        match spawn_clean_env(
            executable_path,
            launch_args,
            None,
            browser_env,
            StdioConfig::Custom {
                stdin: StdioMode::Null,
                stdout: StdioMode::Null,
                stderr: StdioMode::Piped,
            },
        ) {
            Ok(tree) => return Ok(tree),
            Err(err)
                if err.kind() == io::ErrorKind::ExecutableFileBusy
                    && attempt < MAX_BUSY_SPAWN_ATTEMPTS =>
            {
                attempt = attempt.saturating_add(1);
                sleep(Duration::from_millis(15)).await;
            }
            Err(err) => return Err(err),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn launch_args_enforce_loopback_ephemeral_port_isolated_profile_and_reject_overrides() {
        let profile = PathBuf::from("/tmp/oms-isolated-profile");
        let headless_cfg = ManagedBrowserLaunchConfig::default();
        let headless_args =
            ManagedBrowserLauncher::build_launch_args(&headless_cfg, &profile).expect("args");
        assert!(headless_args.contains(&"--remote-debugging-address=127.0.0.1".to_owned()));
        assert!(headless_args.contains(&"--remote-debugging-port=0".to_owned()));
        assert!(headless_args.contains(&format!("--user-data-dir={}", profile.display())));
        assert!(headless_args.contains(&"--headless=new".to_owned()));

        let visible_cfg = ManagedBrowserLaunchConfig::default().with_mode(BrowserMode::Visible);
        let visible_args =
            ManagedBrowserLauncher::build_launch_args(&visible_cfg, &profile).expect("visible");
        assert!(!visible_args.contains(&"--headless=new".to_owned()));

        for dangerous in [
            "--remote-debugging-address=0.0.0.0",
            "-remote-debugging-address=0.0.0.0",
            "/remote-debugging-address=0.0.0.0",
            "--remote-debugging-port=9222",
            "-remote-debugging-port=9222",
            "/remote-debugging-port=9222",
            "-remote-debugging-pipe",
            "/remote-debugging-pipe",
            "--user-data-dir=/home/victim/.config/google-chrome",
            "-user-data-dir=/tmp/hijack",
            "/USER-DATA-DIR=C:\\hijack",
            "--remote-allow-origins=*",
            "-remote-allow-origins=*",
            "/remote-allow-origins=*",
        ] {
            let bad_cfg =
                ManagedBrowserLaunchConfig::default().with_extra_args(vec![dangerous.to_owned()]);
            assert!(
                ManagedBrowserLauncher::build_launch_args(&bad_cfg, &profile).is_err(),
                "expected rejection for `{dangerous}`"
            );
        }
    }

    #[test]
    fn devtools_ws_parsers_enforce_loopback_only_endpoints() {
        assert_eq!(
            parse_devtools_listening_ws_url(
                "DevTools listening on ws://127.0.0.1:41234/devtools/browser/abc-123"
            )
            .as_deref(),
            Some("ws://127.0.0.1:41234/devtools/browser/abc-123")
        );
        assert_eq!(
            parse_devtools_listening_ws_url(
                "DevTools listening on ws://0.0.0.0:41234/devtools/browser/abc-123"
            ),
            None
        );
        assert_eq!(
            parse_devtools_listening_ws_url(
                "DevTools listening on ws://192.168.1.50:9222/devtools/browser/abc"
            ),
            None
        );
        assert_eq!(
            parse_devtools_active_port("45678\n/devtools/browser/guid-1\n").as_deref(),
            Some("ws://127.0.0.1:45678/devtools/browser/guid-1")
        );
        assert_eq!(
            parse_devtools_active_port("0\n/devtools/browser/bad\n"),
            None
        );
        assert!(validate_loopback_ws_url("http://127.0.0.1:9222/json").is_err());
        assert!(validate_loopback_ws_url("ws://user:pass@127.0.0.1:9222/x").is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn launcher_reassembles_split_stderr_banner_and_rejects_exited_child_with_active_port() {
        use std::os::unix::fs::PermissionsExt as _;

        let root = env::temp_dir().join(format!(
            "oms-launcher-edge-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |dur| dur.as_nanos())
        ));
        fs::create_dir_all(&root).expect("create temp root");

        // Split stderr banner across a >50ms pause pointing to a live loopback socket succeeds.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback listener");
        let live_port = listener.local_addr().expect("local_addr").port();
        let expected_ws = format!("ws://127.0.0.1:{live_port}/devtools/browser/split-live");
        let split_script = root.join("split-chrome.sh");
        fs::write(
            &split_script,
            format!(
                "#!/bin/sh\n\
                 printf 'DevTools listening on ' >&2\n\
                 sleep 0.12\n\
                 printf '{expected_ws}\\n' >&2\n\
                 exec tail -f /dev/null\n"
            ),
        )
        .expect("write split script");
        fs::set_permissions(&split_script, fs::Permissions::from_mode(0o755)).expect("chmod");

        let mut launched = ManagedBrowserLauncher::launch(
            ManagedBrowserLaunchConfig::default()
                .with_executable_path(&split_script)
                .with_user_data_dir_root(&root)
                .with_startup_timeout_ms(5_000),
        )
        .await
        .expect("split stderr banner across >50ms boundary must succeed");
        assert_eq!(launched.ws_url(), expected_ws);
        assert!(launched.is_running());
        launched.shutdown().await.expect("shutdown");

        // Child that writes DevToolsActivePort and immediately exits must fail closed reliably.
        let dead_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind dead port");
        let dead_port = dead_listener.local_addr().expect("dead addr").port();
        drop(dead_listener);

        let exiting_script = root.join("exiting-chrome.sh");
        fs::write(
            &exiting_script,
            format!(
                "#!/bin/sh\n\
                 for arg in \"$@\"; do\n\
                   case \"$arg\" in\n\
                     --user-data-dir=*) dir=\"${{arg#--user-data-dir=}}\" ;;\n\
                   esac\n\
                 done\n\
                 sleep 0.08\n\
                 printf '{dead_port}\\n/devtools/browser/dead\\n' > \"$dir/DevToolsActivePort\"\n\
                 exit 1\n"
            ),
        )
        .expect("write exiting script");
        fs::set_permissions(&exiting_script, fs::Permissions::from_mode(0o755)).expect("chmod");

        for _ in 0..5u8 {
            let err = ManagedBrowserLauncher::launch(
                ManagedBrowserLaunchConfig::default()
                    .with_executable_path(&exiting_script)
                    .with_user_data_dir_root(&root)
                    .with_startup_timeout_ms(5_000),
            )
            .await
            .expect_err("exited child with DevToolsActivePort must fail closed");
            assert!(matches!(err, BrowserError::CdpTransport(_)), "got {err:?}");
        }

        // Live child advertising an unbound port must never return readiness (times out cleanly).
        let unbound_script = root.join("unbound-chrome.sh");
        fs::write(
            &unbound_script,
            format!(
                "#!/bin/sh\n\
                 printf 'DevTools listening on ws://127.0.0.1:{dead_port}/devtools/browser/unbound\\n' >&2\n\
                 exec tail -f /dev/null\n"
            ),
        )
        .expect("write unbound script");
        fs::set_permissions(&unbound_script, fs::Permissions::from_mode(0o755)).expect("chmod");
        let timeout_err = ManagedBrowserLauncher::launch(
            ManagedBrowserLaunchConfig::default()
                .with_executable_path(&unbound_script)
                .with_user_data_dir_root(&root)
                .with_startup_timeout_ms(250),
        )
        .await
        .expect_err("unbound loopback port must not report ready");
        assert!(
            matches!(timeout_err, BrowserError::Timeout { .. }),
            "got {timeout_err:?}"
        );

        // Live child publishing a listening loopback port via DevToolsActivePort succeeds cleanly.
        let active_port_script = root.join("active-port-live.sh");
        fs::write(
            &active_port_script,
            format!(
                "#!/bin/sh\n\
                 for arg in \"$@\"; do\n\
                   case \"$arg\" in\n\
                     --user-data-dir=*) dir=\"${{arg#--user-data-dir=}}\" ;;\n\
                   esac\n\
                 done\n\
                 printf '{live_port}\\n/devtools/browser/live-active-port\\n' > \"$dir/DevToolsActivePort\"\n\
                 exec tail -f /dev/null\n"
            ),
        )
        .expect("write live active port script");
        fs::set_permissions(&active_port_script, fs::Permissions::from_mode(0o755)).expect("chmod");
        let mut live_active = ManagedBrowserLauncher::launch(
            ManagedBrowserLaunchConfig::default()
                .with_executable_path(&active_port_script)
                .with_user_data_dir_root(&root)
                .with_startup_timeout_ms(5_000),
        )
        .await
        .expect("live child with listening DevToolsActivePort must succeed");
        assert_eq!(
            live_active.ws_url(),
            format!("ws://127.0.0.1:{live_port}/devtools/browser/live-active-port")
        );
        assert!(live_active.is_running());
        live_active.shutdown().await.expect("shutdown");

        drop(listener);
        drop(fs::remove_dir_all(&root));
    }

    #[test]
    fn launch_args_reject_leading_trailing_control_characters_and_untrimmed_whitespace() {
        let profile = PathBuf::from("/tmp/oms-isolated-profile");
        for malformed in [
            "",
            "   ",
            "\n--disable-gpu\r",
            "\t--disable-gpu",
            "--disable-gpu\t",
            "\x0b--disable-gpu",
            "--disable-gpu\x0c",
            "--disable-gpu\n",
            "\x00--disable-gpu",
            "--disable-gpu\x7f",
            "\u{0085}--disable-gpu",
            "--disable-gpu\u{0085}",
            " --disable-gpu",
            "--disable-gpu ",
            "\n--remote-debugging-port=9222\r",
        ] {
            let cfg =
                ManagedBrowserLaunchConfig::default().with_extra_args(vec![malformed.to_owned()]);
            assert!(
                ManagedBrowserLauncher::build_launch_args(&cfg, &profile).is_err(),
                "expected rejection for malformed launch arg {malformed:?}"
            );
        }

        let valid_cfg = ManagedBrowserLaunchConfig::default().with_extra_args(vec![
            "--disable-gpu".to_owned(),
            "--user-agent=OMS Browser/1.0".to_owned(),
        ]);
        let built =
            ManagedBrowserLauncher::build_launch_args(&valid_cfg, &profile).expect("valid args");
        assert!(built.contains(&"--disable-gpu".to_owned()));
        assert!(built.contains(&"--user-agent=OMS Browser/1.0".to_owned()));
    }
}
