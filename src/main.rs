//! `oms-tool-browser` — Standalone confined Protobuf stdio RPC server binary
//! (RFC-0001 v5 §4.2, §4.3, §4.4 Slot 3, §7 Phase 3, B5).

#![forbid(unsafe_code)]
#![expect(clippy::print_stderr, reason = "command line output")]

use std::{env, process::ExitCode, time::Duration};

use oms_contracts::ConnectionEpoch;
use oms_tool_browser::{BrowserMode, BrowserSecurityPolicy, BrowserToolConfig, serve_tool_stdio};

struct CliOptions {
    connection_epoch: ConnectionEpoch,
    cdp_ws_url: Option<String>,
    mode: BrowserMode,
    allowed_origins: Vec<String>,
    allow_eval: bool,
    timeout_ms: Option<u64>,
}

fn parse_epoch(raw: &str) -> Result<ConnectionEpoch, String> {
    let val: u64 = raw
        .parse()
        .map_err(|error| format!("invalid --connection-epoch `{raw}`: {error}"))?;
    if val == 0 {
        return Err("--connection-epoch must be >= 1".to_owned());
    }
    Ok(ConnectionEpoch::new(val))
}

fn parse_cli_args<I>(args: I) -> Result<CliOptions, String>
where
    I: IntoIterator<Item = String>,
{
    let mut iter = args.into_iter().skip(1);
    let mut connection_epoch = ConnectionEpoch::initial();
    let mut cdp_ws_url = None;
    let mut mode = BrowserMode::Headless;
    let mut allowed_origins = Vec::new();
    let mut allow_eval = false;
    let mut timeout_ms = None;

    while let Some(arg) = iter.next() {
        if arg == "--connection-epoch" {
            let val = iter
                .next()
                .ok_or_else(|| "missing value for --connection-epoch".to_owned())?;
            connection_epoch = parse_epoch(&val)?;
        } else if let Some(val) = arg.strip_prefix("--connection-epoch=") {
            connection_epoch = parse_epoch(val)?;
        } else if arg == "--cdp-ws-url" {
            let val = iter
                .next()
                .ok_or_else(|| "missing value for --cdp-ws-url".to_owned())?;
            cdp_ws_url = Some(val);
        } else if let Some(val) = arg.strip_prefix("--cdp-ws-url=") {
            cdp_ws_url = Some(val.to_owned());
        } else if arg == "--allow-origin" {
            let val = iter
                .next()
                .ok_or_else(|| "missing value for --allow-origin".to_owned())?;
            allowed_origins.push(val);
        } else if let Some(val) = arg.strip_prefix("--allow-origin=") {
            allowed_origins.push(val.to_owned());
        } else if arg == "--headless" {
            mode = BrowserMode::Headless;
        } else if arg == "--visible" {
            mode = BrowserMode::Visible;
        } else if arg == "--allow-eval" {
            allow_eval = true;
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
        mode,
        allowed_origins,
        allow_eval,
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

    let mut policy = BrowserSecurityPolicy::new().with_browser_eval(opts.allow_eval);
    for origin in &opts.allowed_origins {
        match policy.with_allowed_origin(origin) {
            Ok(updated) => policy = updated,
            Err(err) => {
                eprintln!("oms-tool-browser: invalid --allow-origin `{origin}`: {err}");
                return ExitCode::from(2);
            }
        }
    }

    let mut config = BrowserToolConfig::default()
        .with_mode(opts.mode)
        .with_policy(policy);
    if let Some(ws) = opts.cdp_ws_url {
        config.cdp_ws_url = ws;
    }
    if let Some(ms) = opts.timeout_ms {
        config = config.with_command_timeout_ms(ms);
    }

    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("oms-tool-browser: failed to build Tokio runtime: {err}");
            return ExitCode::FAILURE;
        }
    };

    let result = rt.block_on(serve_tool_stdio(config, opts.connection_epoch));
    rt.shutdown_timeout(Duration::from_millis(250));

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("oms-tool-browser: RPC server exited with error: {err}");
            ExitCode::FAILURE
        }
    }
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

        let configured = parse_cli_args(args(&[
            "oms-tool-browser",
            "--connection-epoch=4",
            "--cdp-ws-url",
            "ws://127.0.0.1:9333/devtools/browser",
            "--visible",
            "--allow-origin",
            "https://example.com",
            "--allow-eval",
            "--timeout-ms=5000",
        ]))
        .expect("configured");
        assert_eq!(configured.connection_epoch, ConnectionEpoch::new(4));
        assert_eq!(
            configured.cdp_ws_url.as_deref(),
            Some("ws://127.0.0.1:9333/devtools/browser")
        );
        assert_eq!(configured.mode, BrowserMode::Visible);
        assert_eq!(configured.allowed_origins, vec!["https://example.com"]);
        assert!(configured.allow_eval);
        assert_eq!(configured.timeout_ms, Some(5000));

        assert!(parse_cli_args(args(&["oms-tool-browser", "--connection-epoch", "0"])).is_err());
        assert!(parse_cli_args(args(&["oms-tool-browser", "--unknown-flag"])).is_err());
    }
}
