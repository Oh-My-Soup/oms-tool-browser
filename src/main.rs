//! `oms-tool-browser` — Standalone confined Protobuf stdio RPC server binary
//! (RFC-0001 v5 §4.2, §4.3, §4.4 Slot 3, §7 Phase 3, B5, `[P1-15]`).

#![forbid(unsafe_code)]
#![expect(clippy::print_stderr, reason = "command line output")]

use std::{env, path::PathBuf, process::ExitCode};

use oms_contracts::ConnectionEpoch;
use oms_sdk::{parse_connection_epoch, run_stdio_server};
use oms_tool_browser::{
    BrowserMode, BrowserSecurityPolicy, BrowserToolConfig, OMS_BROWSER_CDP_URL_ENV,
    SubresourceRule, serve_tool_stdio,
};

struct CliOptions {
    connection_epoch: ConnectionEpoch,
    cdp_ws_url: Option<String>,
    auto_launch: Option<bool>,
    chrome_path: Option<PathBuf>,
    workspace_root: Option<PathBuf>,
    download_dir: Option<PathBuf>,
    storage_state_dir: Option<PathBuf>,
    mode: BrowserMode,
    allowed_origins: Vec<String>,
    subresource_rule: SubresourceRule,
    allow_eval: bool,
    allow_storage_state_export: bool,
    timeout_ms: Option<u64>,
}

fn parse_cli_args<I>(args: I) -> Result<CliOptions, String>
where
    I: IntoIterator<Item = String>,
{
    let mut iter = args.into_iter().skip(1);
    let mut connection_epoch = ConnectionEpoch::initial();
    let mut cdp_ws_url = None;
    let mut auto_launch = None;
    let mut chrome_path = None;
    let mut workspace_root = None;
    let mut download_dir = None;
    let mut storage_state_dir = None;
    let mut mode = BrowserMode::Headless;
    let mut allowed_origins = Vec::new();
    let mut subresource_rule = SubresourceRule::default();
    let mut allow_eval = false;
    let mut allow_storage_state_export = false;
    let mut timeout_ms = None;

    while let Some(arg) = iter.next() {
        if arg == "--connection-epoch" {
            let val = iter
                .next()
                .ok_or_else(|| "missing value for --connection-epoch".to_owned())?;
            connection_epoch = parse_connection_epoch(&val)?;
        } else if let Some(val) = arg.strip_prefix("--connection-epoch=") {
            connection_epoch = parse_connection_epoch(val)?;
        } else if arg == "--cdp-ws-url" {
            let val = iter
                .next()
                .ok_or_else(|| "missing value for --cdp-ws-url".to_owned())?;
            cdp_ws_url = Some(val);
        } else if let Some(val) = arg.strip_prefix("--cdp-ws-url=") {
            cdp_ws_url = Some(val.to_owned());
        } else if arg == "--auto-launch" {
            auto_launch = Some(true);
        } else if arg == "--no-auto-launch" {
            auto_launch = Some(false);
        } else if arg == "--chrome-path" {
            let val = iter
                .next()
                .ok_or_else(|| "missing value for --chrome-path".to_owned())?;
            chrome_path = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--chrome-path=") {
            chrome_path = Some(PathBuf::from(val));
        } else if arg == "--workspace-root" {
            let val = iter
                .next()
                .ok_or_else(|| "missing value for --workspace-root".to_owned())?;
            workspace_root = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--workspace-root=") {
            workspace_root = Some(PathBuf::from(val));
        } else if arg == "--download-dir" {
            let val = iter
                .next()
                .ok_or_else(|| "missing value for --download-dir".to_owned())?;
            download_dir = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--download-dir=") {
            download_dir = Some(PathBuf::from(val));
        } else if arg == "--storage-state-dir" {
            let val = iter
                .next()
                .ok_or_else(|| "missing value for --storage-state-dir".to_owned())?;
            storage_state_dir = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--storage-state-dir=") {
            storage_state_dir = Some(PathBuf::from(val));
        } else if arg == "--allow-origin" {
            let val = iter
                .next()
                .ok_or_else(|| "missing value for --allow-origin".to_owned())?;
            allowed_origins.push(val);
        } else if let Some(val) = arg.strip_prefix("--allow-origin=") {
            allowed_origins.push(val.to_owned());
        } else if arg == "--allow-public-subresources" {
            subresource_rule = SubresourceRule::PublicOrigins;
        } else if arg == "--headless" {
            mode = BrowserMode::Headless;
        } else if arg == "--visible" {
            mode = BrowserMode::Visible;
        } else if arg == "--allow-eval" {
            allow_eval = true;
        } else if arg == "--allow-storage-state-export" {
            allow_storage_state_export = true;
        } else if arg == "--timeout-ms" {
            let val = iter
                .next()
                .ok_or_else(|| "missing value for --timeout-ms".to_owned())?;
            timeout_ms = Some(
                val.parse::<u64>()
                    .map_err(|error| format!("invalid --timeout-ms `{val}`: {error}"))?,
            );
        } else if let Some(val) = arg.strip_prefix("--timeout-ms=") {
            timeout_ms = Some(
                val.parse::<u64>()
                    .map_err(|error| format!("invalid --timeout-ms `{val}`: {error}"))?,
            );
        } else {
            return Err(format!("unknown argument `{arg}`"));
        }
    }

    Ok(CliOptions {
        connection_epoch,
        cdp_ws_url,
        auto_launch,
        chrome_path,
        workspace_root,
        download_dir,
        storage_state_dir,
        mode,
        allowed_origins,
        subresource_rule,
        allow_eval,
        allow_storage_state_export,
        timeout_ms,
    })
}

fn main() -> ExitCode {
    let opts = match parse_cli_args(env::args()) {
        Ok(options) => options,
        Err(msg) => {
            eprintln!("oms-tool-browser: {msg}");
            return ExitCode::from(2);
        }
    };

    let mut policy = BrowserSecurityPolicy::new()
        .with_browser_eval(opts.allow_eval)
        .with_browser_storage_state_export(opts.allow_storage_state_export)
        .with_subresource_rule(opts.subresource_rule);
    for origin in &opts.allowed_origins {
        match policy.with_allowed_origin(origin) {
            Ok(updated) => policy = updated,
            Err(err) => {
                eprintln!("oms-tool-browser: invalid --allow-origin `{origin}`: {err}");
                return ExitCode::from(2);
            }
        }
    }

    let env_cdp_url = env::var(OMS_BROWSER_CDP_URL_ENV)
        .ok()
        .filter(|val| !val.trim().is_empty());
    let mut config = match (opts.cdp_ws_url.or(env_cdp_url), opts.auto_launch) {
        (Some(ws), Some(auto)) => BrowserToolConfig::new(ws).with_auto_launch(auto),
        (Some(ws), None) => BrowserToolConfig::new(ws),
        (None, Some(false)) => BrowserToolConfig::default().with_auto_launch(false),
        (None, Some(true) | None) => BrowserToolConfig::managed(),
    };
    config = config.with_mode(opts.mode).with_policy(policy);
    if let Some(chrome) = opts.chrome_path {
        config.launch_config = config.launch_config.with_executable_path(chrome);
    }
    if let Some(root) = opts.workspace_root {
        config = config.with_workspace_root(root);
    }
    if let Some(dir) = opts.download_dir {
        config = config.with_download_dir(dir);
    }
    if let Some(dir) = opts.storage_state_dir {
        config = config.with_storage_state_dir(dir);
    }
    if let Some(ms) = opts.timeout_ms {
        config = config.with_command_timeout_ms(ms);
    }

    run_stdio_server(
        "oms-tool-browser",
        serve_tool_stdio(config, opts.connection_epoch),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(raw: &[&str]) -> Vec<String> {
        raw.iter().map(|value| (*value).to_owned()).collect()
    }

    #[test]
    fn cli_parser_validates_epochs_modes_origins_and_flags() {
        let defaults = parse_cli_args(args(&["oms-tool-browser"])).expect("defaults");
        assert_eq!(defaults.connection_epoch, ConnectionEpoch::initial());
        assert_eq!(defaults.mode, BrowserMode::Headless);
        assert!(!defaults.allow_eval);
        assert!(!defaults.allow_storage_state_export);
        assert_eq!(defaults.storage_state_dir, None);
        assert_eq!(defaults.subresource_rule, SubresourceRule::GrantedOrigins);
        assert_eq!(defaults.auto_launch, None);

        let configured = parse_cli_args(args(&[
            "oms-tool-browser",
            "--connection-epoch=4",
            "--cdp-ws-url",
            "ws://127.0.0.1:9333/devtools/browser",
            "--auto-launch",
            "--chrome-path=/usr/bin/chromium",
            "--workspace-root=/tmp/work",
            "--download-dir=/tmp/dl",
            "--storage-state-dir=/tmp/private-state",
            "--visible",
            "--allow-origin",
            "https://example.com",
            "--allow-public-subresources",
            "--allow-eval",
            "--allow-storage-state-export",
            "--timeout-ms=5000",
        ]))
        .expect("configured");
        assert_eq!(configured.connection_epoch, ConnectionEpoch::new(4));
        assert_eq!(
            configured.cdp_ws_url.as_deref(),
            Some("ws://127.0.0.1:9333/devtools/browser")
        );
        assert_eq!(configured.auto_launch, Some(true));
        assert_eq!(
            configured.chrome_path,
            Some(PathBuf::from("/usr/bin/chromium"))
        );
        assert_eq!(configured.workspace_root, Some(PathBuf::from("/tmp/work")));
        assert_eq!(configured.download_dir, Some(PathBuf::from("/tmp/dl")));
        assert_eq!(
            configured.storage_state_dir,
            Some(PathBuf::from("/tmp/private-state"))
        );
        assert_eq!(configured.mode, BrowserMode::Visible);
        assert_eq!(configured.allowed_origins, vec!["https://example.com"]);
        assert_eq!(configured.subresource_rule, SubresourceRule::PublicOrigins);
        assert!(configured.allow_eval);
        assert!(configured.allow_storage_state_export);
        assert_eq!(configured.timeout_ms, Some(5000));

        assert!(parse_cli_args(args(&["oms-tool-browser", "--connection-epoch", "0"])).is_err());
        assert!(parse_cli_args(args(&["oms-tool-browser", "--unknown-flag"])).is_err());
    }
}
