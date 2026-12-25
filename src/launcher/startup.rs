//! Startup readiness polling, cancellation-safe stderr scanning, and loopback TCP probing for
//! [`ManagedBrowserLauncher`](super::ManagedBrowserLauncher).

use std::{path::Path, time::Duration};

use oms_confinement::ProcessTree;
use oms_platform_fs_safe::ConfinedRoot;
use tokio::{
    io::AsyncReadExt,
    net::TcpStream,
    time::{Instant, timeout},
};
use url::Url;

use super::{
    MAX_ACTIVE_PORT_FILE_BYTES, MAX_STARTUP_STDERR_BYTES, MAX_STARTUP_STDERR_LINE_BYTES,
    parse_devtools_active_port, parse_devtools_listening_ws_url,
};
use crate::error::BrowserError;

/// Bounded, cancellation-safe line accumulator for browser startup stderr (`CS-37`).
#[derive(Default)]
pub(super) struct StartupStderrScanner {
    pending_line: Vec<u8>,
    pending_line_overflowed: bool,
    stderr_tail: String,
}

impl StartupStderrScanner {
    pub(super) fn ingest_chunk(&mut self, bytes: &[u8]) -> Option<String> {
        for &byte in bytes {
            if byte == b'\n' {
                if let Some(ws_url) = self.flush_pending_line() {
                    return Some(ws_url);
                }
            } else if !self.pending_line_overflowed {
                if self.pending_line.len() < MAX_STARTUP_STDERR_LINE_BYTES {
                    self.pending_line.push(byte);
                } else {
                    self.pending_line_overflowed = true;
                }
            }
        }
        None
    }

    pub(super) fn flush_pending_line(&mut self) -> Option<String> {
        if self.pending_line.is_empty() {
            self.pending_line_overflowed = false;
            return None;
        }
        let line = String::from_utf8_lossy(&self.pending_line).into_owned();
        self.pending_line.clear();
        self.pending_line_overflowed = false;

        if self.stderr_tail.len() < MAX_STARTUP_STDERR_BYTES {
            let budget = MAX_STARTUP_STDERR_BYTES.saturating_sub(self.stderr_tail.len());
            let kept = line.floor_char_boundary(budget);
            self.stderr_tail
                .push_str(line.get(..kept).unwrap_or_default());
            if self.stderr_tail.len() < MAX_STARTUP_STDERR_BYTES {
                self.stderr_tail.push('\n');
            }
        }
        parse_devtools_listening_ws_url(&line)
    }

    pub(super) fn tail(&self) -> &str {
        self.stderr_tail.trim()
    }
}

fn child_exited_error(status: std::process::ExitStatus, stderr_tail: &str) -> BrowserError {
    BrowserError::CdpTransport(if stderr_tail.is_empty() {
        format!("managed browser exited before publishing CDP endpoint (status={status})")
    } else {
        format!(
            "managed browser exited before publishing CDP endpoint (status={status}): {stderr_tail}"
        )
    })
}

fn ensure_child_alive(child: &mut ProcessTree, stderr_tail: &str) -> Result<(), BrowserError> {
    match child.try_wait() {
        Ok(None) => Ok(()),
        Ok(Some(status)) => Err(child_exited_error(status, stderr_tail)),
        Err(error) => Err(BrowserError::CdpTransport(format!(
            "failed polling managed browser process status: {error}"
        ))),
    }
}

/// Wait briefly on `child.wait()` so a child whose stderr pipe closed during kernel exit
/// (`exit_files()` before `exit_notify()`) is reaped and rejected immediately instead of racing.
async fn await_child_exit_briefly(
    child: &mut ProcessTree,
    grace: Duration,
    stderr_tail: &str,
) -> Result<(), BrowserError> {
    ensure_child_alive(child, stderr_tail)?;
    if grace.is_zero() {
        return Ok(());
    }
    match timeout(grace, child.wait()).await {
        Ok(Ok(status)) => Err(child_exited_error(status, stderr_tail)),
        Ok(Err(error)) => Err(BrowserError::CdpTransport(format!(
            "failed awaiting managed browser process status: {error}"
        ))),
        Err(_) => Ok(()),
    }
}

/// Verify the reported loopback CDP endpoint is actively accepting TCP connections before
/// returning readiness.
async fn probe_loopback_ws_ready(ws_url: &str, probe_timeout: Duration) -> bool {
    let Ok(parsed) = Url::parse(ws_url) else {
        return false;
    };
    let Some(port) = parsed.port().filter(|&port| port != 0) else {
        return false;
    };
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let normalized = host
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(host);
    let connect_fut = async {
        if let Ok(ip) = normalized.parse::<std::net::IpAddr>() {
            TcpStream::connect((ip, port)).await
        } else {
            TcpStream::connect((normalized, port)).await
        }
    };
    matches!(timeout(probe_timeout, connect_fut).await, Ok(Ok(_)))
}

fn read_devtools_active_port(profile_root: Option<&ConfinedRoot>) -> Option<String> {
    let bounded = profile_root?
        .read_file_bounded("DevToolsActivePort", MAX_ACTIVE_PORT_FILE_BYTES)
        .ok()?;
    if bounded.truncated {
        return None;
    }
    let content = std::str::from_utf8(&bounded.bytes).ok()?;
    parse_devtools_active_port(content)
}

pub(super) async fn await_devtools_ws_url(
    child: &mut ProcessTree,
    user_data_dir: &Path,
    startup_timeout: Duration,
) -> Result<String, BrowserError> {
    let deadline = Instant::now() + startup_timeout;
    let confined_profile = ConfinedRoot::open(user_data_dir).ok();
    let mut stderr = child.take_stderr();
    let mut scanner = StartupStderrScanner::default();
    let mut chunk = [0u8; 4096];
    let mut discovered_ws: Option<String> = None;

    loop {
        ensure_child_alive(child, scanner.tail())?;

        if discovered_ws.is_none() {
            discovered_ws = read_devtools_active_port(confined_profile.as_ref());
        }

        let remaining = deadline.saturating_duration_since(Instant::now());
        if let Some(ws_url) = discovered_ws.as_deref() {
            let probe_budget = remaining.min(Duration::from_millis(100));
            if !probe_budget.is_zero() && probe_loopback_ws_ready(ws_url, probe_budget).await {
                ensure_child_alive(child, scanner.tail())?;
                return Ok(ws_url.to_owned());
            }
            ensure_child_alive(child, scanner.tail())?;
        }

        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(BrowserError::Timeout {
                operation: "managed browser startup (DevTools WebSocket)".to_owned(),
                timeout_ms: u64::try_from(startup_timeout.as_millis()).unwrap_or(u64::MAX),
            });
        }

        if let Some(pipe) = stderr.as_mut() {
            let poll_cap = if discovered_ws.is_some() {
                Duration::from_millis(25)
            } else {
                Duration::from_millis(50)
            };
            let poll_slice = remaining.min(poll_cap);
            // `AsyncReadExt::read` is cancellation-safe; partial lines are preserved in `scanner`.
            match timeout(poll_slice, pipe.read(&mut chunk)).await {
                Ok(Ok(0)) => {
                    if let Some(ws_url) = scanner.flush_pending_line() {
                        discovered_ws = Some(ws_url);
                    }
                    stderr = None;
                    let grace = deadline
                        .saturating_duration_since(Instant::now())
                        .min(Duration::from_millis(50));
                    await_child_exit_briefly(child, grace, scanner.tail()).await?;
                }
                Ok(Err(_)) => {
                    stderr = None;
                    let grace = deadline
                        .saturating_duration_since(Instant::now())
                        .min(Duration::from_millis(50));
                    await_child_exit_briefly(child, grace, scanner.tail()).await?;
                }
                Ok(Ok(bytes_read)) => {
                    if let Some(ws_url) =
                        scanner.ingest_chunk(chunk.get(..bytes_read).unwrap_or_default())
                    {
                        discovered_ws = Some(ws_url);
                    }
                }
                Err(_) => {}
            }
        } else {
            let wait_slice = remaining.min(Duration::from_millis(25));
            await_child_exit_briefly(child, wait_slice, scanner.tail()).await?;
        }

        ensure_child_alive(child, scanner.tail())?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn startup_stderr_scanner_preserves_split_lines_and_bounds_oversized_lines() {
        let mut scanner = StartupStderrScanner::default();

        assert_eq!(scanner.ingest_chunk(b"DevTools listen"), None);
        assert_eq!(
            scanner.ingest_chunk(b"ing on ws://127.0.0.1:41234/devtools/browser/split-ok\n"),
            Some("ws://127.0.0.1:41234/devtools/browser/split-ok".to_owned())
        );

        let huge = vec![b'A'; MAX_STARTUP_STDERR_LINE_BYTES * 3];
        assert_eq!(scanner.ingest_chunk(&huge), None);
        assert_eq!(scanner.pending_line.len(), MAX_STARTUP_STDERR_LINE_BYTES);
        assert_eq!(
            scanner.ingest_chunk(
                b"\nDevTools listening on ws://127.0.0.1:45555/devtools/browser/after-huge\n"
            ),
            Some("ws://127.0.0.1:45555/devtools/browser/after-huge".to_owned())
        );
    }
}
