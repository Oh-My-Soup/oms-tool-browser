//! Chromium/Chrome/Edge cross-platform executable discovery (`CHROME_PATH`, `PATH`, and standard
//! Linux / macOS / Windows install locations).

use std::{
    env, fs,
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};

/// Chromium-family executable flavor identified during discovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BrowserExecutableKind {
    Chrome,
    Chromium,
    Edge,
    Custom,
}

/// Target operating system family used by [`discover_browser_candidates`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BrowserPlatform {
    Linux,
    MacOs,
    Windows,
}

impl BrowserPlatform {
    /// Detect the current compilation target platform.
    pub const fn current() -> Self {
        if cfg!(target_os = "macos") {
            Self::MacOs
        } else if cfg!(target_os = "windows") {
            Self::Windows
        } else {
            Self::Linux
        }
    }
}

/// How a browser executable candidate was discovered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiscoverySource {
    EnvChromePath,
    EnvPuppeteerExecutablePath,
    PathLookup,
    StandardLocation,
}

/// Candidate browser binary produced by discovery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredBrowser {
    pub path: PathBuf,
    pub kind: BrowserExecutableKind,
    pub source: DiscoverySource,
}

/// Environment snapshot controlling Chromium/Chrome/Edge auto-discovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrowserDiscoveryConfig {
    pub chrome_path: Option<String>,
    pub puppeteer_executable_path: Option<String>,
    pub path_env: Option<String>,
    pub home_dir: Option<PathBuf>,
    pub program_files: Option<PathBuf>,
    pub program_files_x86: Option<PathBuf>,
    pub local_app_data: Option<PathBuf>,
    pub platform: BrowserPlatform,
}

impl Default for BrowserDiscoveryConfig {
    fn default() -> Self {
        Self::from_env()
    }
}

impl BrowserDiscoveryConfig {
    /// Capture discovery settings from the current process environment.
    pub fn from_env() -> Self {
        let home_dir = env::var_os("HOME")
            .or_else(|| env::var_os("USERPROFILE"))
            .map(PathBuf::from);
        Self {
            chrome_path: env::var("CHROME_PATH")
                .ok()
                .filter(|val| !val.trim().is_empty()),
            puppeteer_executable_path: env::var("PUPPETEER_EXECUTABLE_PATH")
                .ok()
                .filter(|val| !val.trim().is_empty()),
            path_env: env::var("PATH").ok(),
            home_dir,
            program_files: env::var_os("ProgramFiles").map(PathBuf::from),
            program_files_x86: env::var_os("ProgramFiles(x86)").map(PathBuf::from),
            local_app_data: env::var_os("LOCALAPPDATA").map(PathBuf::from),
            platform: BrowserPlatform::current(),
        }
    }
}

/// Classify a candidate executable path into Chrome, Chromium, Edge, or Custom.
pub fn classify_browser_executable(path: &Path) -> BrowserExecutableKind {
    let lower = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    if lower.contains("msedge") || lower.contains("edge") {
        BrowserExecutableKind::Edge
    } else if lower.contains("chromium") {
        BrowserExecutableKind::Chromium
    } else if lower.contains("chrome") {
        BrowserExecutableKind::Chrome
    } else {
        BrowserExecutableKind::Custom
    }
}

/// Enumerate ordered Chromium/Chrome/Edge candidate paths for `config` without touching disk.
///
/// Priority order:
/// 1. `CHROME_PATH`
/// 2. `PUPPETEER_EXECUTABLE_PATH`
/// 3. `PATH` lookup (platform-specific binary names)
/// 4. Standard Linux / macOS / Windows install locations
pub fn discover_browser_candidates(config: &BrowserDiscoveryConfig) -> Vec<DiscoveredBrowser> {
    let mut out = Vec::new();
    let mut push_unique = |path: PathBuf, source: DiscoverySource| {
        if !path.as_os_str().is_empty()
            && !out
                .iter()
                .any(|entry: &DiscoveredBrowser| entry.path == path)
        {
            let kind = classify_browser_executable(&path);
            out.push(DiscoveredBrowser { path, kind, source });
        }
    };

    if let Some(raw) = config.chrome_path.as_deref().map(str::trim) {
        if !raw.is_empty() {
            push_unique(PathBuf::from(raw), DiscoverySource::EnvChromePath);
        }
    }
    if let Some(raw) = config.puppeteer_executable_path.as_deref().map(str::trim) {
        if !raw.is_empty() {
            push_unique(
                PathBuf::from(raw),
                DiscoverySource::EnvPuppeteerExecutablePath,
            );
        }
    }

    let path_names: &[&str] = match config.platform {
        BrowserPlatform::Linux => &[
            "google-chrome-stable",
            "google-chrome",
            "chromium",
            "chromium-browser",
            "chrome",
            "microsoft-edge-stable",
            "microsoft-edge",
            "ungoogled-chromium",
            "ungoogled-chromium-browser",
        ],
        BrowserPlatform::MacOs => &["google-chrome", "chromium", "microsoft-edge"],
        BrowserPlatform::Windows => &["chrome.exe", "msedge.exe", "chromium.exe"],
    };

    if let Some(path_env) = &config.path_env {
        let separator = match config.platform {
            BrowserPlatform::Windows => ';',
            BrowserPlatform::Linux | BrowserPlatform::MacOs => ':',
        };
        for dir in path_env.split(separator).filter(|seg| !seg.is_empty()) {
            let dir_path = Path::new(dir);
            for bin_name in path_names {
                push_unique(dir_path.join(bin_name), DiscoverySource::PathLookup);
            }
        }
    }

    match config.platform {
        BrowserPlatform::Linux => {
            for fixed in [
                "/usr/bin/google-chrome-stable",
                "/usr/bin/google-chrome",
                "/usr/bin/chromium",
                "/usr/bin/chromium-browser",
                "/usr/bin/microsoft-edge-stable",
                "/usr/bin/microsoft-edge",
                "/snap/bin/chromium",
                "/var/lib/flatpak/exports/bin/com.google.Chrome",
                "/var/lib/flatpak/exports/bin/org.chromium.Chromium",
                "/usr/bin/ungoogled-chromium",
                "/usr/bin/ungoogled-chromium-browser",
                "/var/lib/flatpak/exports/bin/io.github.ungoogled_software.ungoogled_chromium",
                "/run/current-system/sw/bin/chromium",
            ] {
                push_unique(PathBuf::from(fixed), DiscoverySource::StandardLocation);
            }
            if let Some(home) = &config.home_dir {
                push_unique(
                    home.join(".nix-profile/bin/chromium"),
                    DiscoverySource::StandardLocation,
                );
                push_unique(
                    home.join(
                        ".local/share/flatpak/exports/bin/io.github.ungoogled_software.ungoogled_chromium",
                    ),
                    DiscoverySource::StandardLocation,
                );
            }
        }
        BrowserPlatform::MacOs => {
            let mut app_roots = vec![PathBuf::from("/Applications")];
            if let Some(home) = &config.home_dir {
                app_roots.push(home.join("Applications"));
            }
            let bundle_relpaths = [
                "Google Chrome.app/Contents/MacOS/Google Chrome",
                "Google Chrome Beta.app/Contents/MacOS/Google Chrome Beta",
                "Google Chrome Dev.app/Contents/MacOS/Google Chrome Dev",
                "Google Chrome Canary.app/Contents/MacOS/Google Chrome Canary",
                "Chromium.app/Contents/MacOS/Chromium",
                "Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
                "Microsoft Edge Beta.app/Contents/MacOS/Microsoft Edge Beta",
                "Microsoft Edge Dev.app/Contents/MacOS/Microsoft Edge Dev",
            ];
            for root in app_roots {
                for rel in bundle_relpaths {
                    push_unique(root.join(rel), DiscoverySource::StandardLocation);
                }
            }
        }
        BrowserPlatform::Windows => {
            let program_files = config
                .program_files
                .clone()
                .unwrap_or_else(|| PathBuf::from(r"C:\Program Files"));
            let program_files_x86 = config
                .program_files_x86
                .clone()
                .unwrap_or_else(|| PathBuf::from(r"C:\Program Files (x86)"));
            let local_app_data = config.local_app_data.clone().or_else(|| {
                config
                    .home_dir
                    .as_ref()
                    .map(|home| home.join("AppData").join("Local"))
            });

            for candidate in [
                program_files
                    .join("Google")
                    .join("Chrome")
                    .join("Application")
                    .join("chrome.exe"),
                program_files_x86
                    .join("Google")
                    .join("Chrome")
                    .join("Application")
                    .join("chrome.exe"),
                program_files
                    .join("Chromium")
                    .join("Application")
                    .join("chrome.exe"),
                program_files
                    .join("Microsoft")
                    .join("Edge")
                    .join("Application")
                    .join("msedge.exe"),
                program_files_x86
                    .join("Microsoft")
                    .join("Edge")
                    .join("Application")
                    .join("msedge.exe"),
            ] {
                push_unique(candidate, DiscoverySource::StandardLocation);
            }
            if let Some(local) = local_app_data {
                push_unique(
                    local
                        .join("Google")
                        .join("Chrome")
                        .join("Application")
                        .join("chrome.exe"),
                    DiscoverySource::StandardLocation,
                );
                push_unique(
                    local
                        .join("Chromium")
                        .join("Application")
                        .join("chrome.exe"),
                    DiscoverySource::StandardLocation,
                );
                push_unique(
                    local
                        .join("Microsoft")
                        .join("Edge")
                        .join("Application")
                        .join("msedge.exe"),
                    DiscoverySource::StandardLocation,
                );
            }
        }
    }

    out
}

/// Check whether `path` refers to an existing executable regular file on the current OS.
pub fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Resolve the first matching browser executable using a caller-supplied existence predicate.
pub fn discover_browser_executable_with<F>(
    config: &BrowserDiscoveryConfig,
    mut is_executable: F,
) -> Option<DiscoveredBrowser>
where
    F: FnMut(&Path) -> bool,
{
    discover_browser_candidates(config)
        .into_iter()
        .find(|candidate| is_executable(&candidate.path))
}

/// Discover the first launchable Chromium/Chrome/Edge executable on the current host.
pub fn discover_browser_executable(config: &BrowserDiscoveryConfig) -> Option<DiscoveredBrowser> {
    discover_browser_executable_with(config, is_executable_file)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovery_prioritizes_chrome_path_then_path_lookup_then_standard_locations() {
        let config = BrowserDiscoveryConfig {
            chrome_path: Some("/custom/bin/chrome".to_owned()),
            puppeteer_executable_path: Some("/pptr/chromium".to_owned()),
            path_env: Some("/usr/local/bin:/usr/bin".to_owned()),
            home_dir: Some(PathBuf::from("/home/alice")),
            program_files: None,
            program_files_x86: None,
            local_app_data: None,
            platform: BrowserPlatform::Linux,
        };
        let candidates = discover_browser_candidates(&config);
        assert_eq!(candidates[0].path, Path::new("/custom/bin/chrome"));
        assert_eq!(candidates[0].source, DiscoverySource::EnvChromePath);
        assert_eq!(candidates[1].path, Path::new("/pptr/chromium"));
        assert_eq!(
            candidates[1].source,
            DiscoverySource::EnvPuppeteerExecutablePath
        );
        assert!(candidates.iter().any(|entry| {
            entry.path == Path::new("/usr/bin/microsoft-edge-stable")
                && entry.kind == BrowserExecutableKind::Edge
        }));

        let selected = discover_browser_executable_with(&config, |candidate| {
            candidate == Path::new("/usr/bin/chromium")
        })
        .expect("finds matching candidate");
        assert_eq!(selected.path, Path::new("/usr/bin/chromium"));
        assert_eq!(selected.kind, BrowserExecutableKind::Chromium);
    }

    #[test]
    fn discovery_enumerates_macos_and_windows_standard_locations() {
        let mac = BrowserDiscoveryConfig {
            chrome_path: None,
            puppeteer_executable_path: None,
            path_env: None,
            home_dir: Some(PathBuf::from("/Users/alice")),
            program_files: None,
            program_files_x86: None,
            local_app_data: None,
            platform: BrowserPlatform::MacOs,
        };
        let mac_candidates = discover_browser_candidates(&mac);
        assert!(mac_candidates.iter().any(|entry| {
            entry.path == Path::new("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
        }));
        assert!(mac_candidates.iter().any(|entry| {
            entry.path
                == Path::new(
                    "/Users/alice/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
                )
        }));

        let win = BrowserDiscoveryConfig {
            chrome_path: None,
            puppeteer_executable_path: None,
            path_env: None,
            home_dir: Some(PathBuf::from(r"C:\Users\alice")),
            program_files: Some(PathBuf::from(r"C:\Program Files")),
            program_files_x86: Some(PathBuf::from(r"C:\Program Files (x86)")),
            local_app_data: Some(PathBuf::from(r"C:\Users\alice\AppData\Local")),
            platform: BrowserPlatform::Windows,
        };
        let win_candidates = discover_browser_candidates(&win);
        assert!(win_candidates.iter().any(|entry| {
            entry.kind == BrowserExecutableKind::Chrome
                && entry.path.to_string_lossy().ends_with("chrome.exe")
        }));
        assert!(win_candidates.iter().any(|entry| {
            entry.kind == BrowserExecutableKind::Edge
                && entry.path.to_string_lossy().ends_with("msedge.exe")
        }));
    }
}
