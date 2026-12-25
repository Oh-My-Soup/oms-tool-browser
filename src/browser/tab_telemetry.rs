//! Background per-tab CDP telemetry collector wiring console, network, download, JS dialog,
//! and tracing events into bounded in-memory buffers.

use std::{
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};

use serde_json::Value;
use tokio::{
    sync::{Notify, broadcast::error::RecvError},
    task::JoinHandle,
};

use crate::{
    cdp::{CdpClient, CdpEvent},
    error::BrowserError,
    telemetry::{
        ConsoleQuery, ConsoleRingBuffer, ConsoleSnapshot, DialogPolicy, DialogState, DialogTracker,
        DownloadTracker, NetworkQuery, NetworkRingBuffer, NetworkSnapshot, TraceCollector,
        TrackedDownload,
    },
};

#[derive(Default)]
struct TelemetryState {
    console: ConsoleRingBuffer,
    network: NetworkRingBuffer,
    downloads: DownloadTracker,
    dialogs: DialogTracker,
    trace: TraceCollector,
}

/// Per-tab background subscriber updating bounded telemetry buffers and optional dialog auto-policy.
pub(super) struct TabTelemetry {
    state: Arc<Mutex<TelemetryState>>,
    trace_complete_notify: Arc<Notify>,
    task: JoinHandle<()>,
}

impl TabTelemetry {
    pub(super) fn spawn(
        client: &CdpClient,
        session_id: Option<String>,
        download_dir: Option<PathBuf>,
    ) -> Self {
        let mut initial = TelemetryState::default();
        if let Some(dir) = download_dir {
            initial.downloads.set_download_dir(dir);
        }
        let state = Arc::new(Mutex::new(initial));
        let trace_complete_notify = Arc::new(Notify::new());
        let events = client.subscribe_events();
        let task = tokio::spawn(collect_telemetry_events(
            client.clone(),
            session_id,
            events,
            Arc::clone(&state),
            Arc::clone(&trace_complete_notify),
        ));
        Self {
            state,
            trace_complete_notify,
            task,
        }
    }

    pub(super) fn query_console(&self, query: &ConsoleQuery) -> ConsoleSnapshot {
        self.state.lock().map_or_else(
            |_| ConsoleSnapshot {
                entries: Vec::new(),
                next_seq: 1,
                dropped_count: 0,
            },
            |mut guard| guard.console.query(query),
        )
    }

    pub(super) fn query_network(&self, query: &NetworkQuery) -> NetworkSnapshot {
        self.state.lock().map_or_else(
            |_| NetworkSnapshot {
                entries: Vec::new(),
                next_seq: 1,
                dropped_count: 0,
            },
            |mut guard| guard.network.query(query),
        )
    }

    pub(super) fn export_har(&self, page_url: &str, max_entries: Option<usize>) -> Value {
        self.state.lock().map_or_else(
            |_| serde_json::json!({ "log": { "version": "1.2", "entries": [] } }),
            |guard| guard.network.export_har(page_url, max_entries),
        )
    }

    pub(super) fn set_download_dir(&self, dir: PathBuf) {
        if let Ok(mut guard) = self.state.lock() {
            guard.downloads.set_download_dir(dir);
        }
    }

    pub(super) fn download_dir(&self) -> Option<PathBuf> {
        self.state
            .lock()
            .ok()
            .and_then(|guard| guard.downloads.download_dir().map(Path::to_path_buf))
    }

    pub(super) fn list_downloads(&self) -> Vec<TrackedDownload> {
        self.state
            .lock()
            .map_or_default(|guard| guard.downloads.list())
    }

    pub(super) fn clear_downloads(&self) {
        if let Ok(mut guard) = self.state.lock() {
            guard.downloads.clear();
        }
    }

    pub(super) fn dialog_state(&self) -> DialogState {
        self.state
            .lock()
            .map_or_else(|_| DialogState::default(), |guard| guard.dialogs.state())
    }

    pub(super) fn set_dialog_policy(&self, policy: Option<DialogPolicy>) {
        if let Ok(mut guard) = self.state.lock() {
            guard.dialogs.set_policy(policy);
        }
    }

    pub(super) fn mark_dialog_closed(&self) {
        if let Ok(mut guard) = self.state.lock() {
            guard.dialogs.record_closed();
        }
    }

    pub(super) fn start_trace(&self) -> Result<(), BrowserError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| BrowserError::CdpTransport("tab telemetry lock poisoned".to_owned()))?;
        guard.trace.start()
    }

    pub(super) fn cancel_trace(&self) {
        if let Ok(mut guard) = self.state.lock() {
            if guard.trace.is_active() {
                drop(guard.trace.finish());
            }
        }
    }

    pub(super) async fn wait_trace_complete(&self, wait_timeout: Duration) {
        let already = self
            .state
            .lock()
            .is_ok_and(|guard| guard.trace.is_completed());
        if already {
            return;
        }
        drop(tokio::time::timeout(wait_timeout, self.trace_complete_notify.notified()).await);
    }

    pub(super) fn finish_trace(&self) -> Result<(Vec<Value>, usize, bool), BrowserError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| BrowserError::CdpTransport("tab telemetry lock poisoned".to_owned()))?;
        guard.trace.finish()
    }
}

impl Drop for TabTelemetry {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn event_matches_session(expected: Option<&str>, event: &CdpEvent) -> bool {
    match (expected, event.session_id.as_deref()) {
        // Browser-level download/tracing events often omit `sessionId`.
        (_, None) | (None, Some(_)) => true,
        (Some(ours), Some(theirs)) => ours == theirs,
    }
}

async fn collect_telemetry_events(
    client: CdpClient,
    session_id: Option<String>,
    mut events: tokio::sync::broadcast::Receiver<CdpEvent>,
    state: Arc<Mutex<TelemetryState>>,
    trace_complete_notify: Arc<Notify>,
) {
    loop {
        match events.recv().await {
            Ok(event) => {
                if !event_matches_session(session_id.as_deref(), &event) {
                    continue;
                }
                let auto_dialog_policy = {
                    let Ok(mut guard) = state.lock() else {
                        return;
                    };
                    match event.method.as_str() {
                        "Runtime.consoleAPICalled" => {
                            guard.console.record_cdp_console_api(&event.params);
                            None
                        }
                        "Runtime.exceptionThrown" => {
                            guard.console.record_cdp_exception(&event.params);
                            None
                        }
                        "Network.requestWillBeSent" => {
                            guard.network.record_request_will_be_sent(&event.params);
                            None
                        }
                        "Network.responseReceived" => {
                            guard.network.record_response_received(&event.params);
                            None
                        }
                        "Network.loadingFinished" => {
                            guard.network.record_loading_finished(&event.params);
                            None
                        }
                        "Network.loadingFailed" => {
                            guard.network.record_loading_failed(&event.params);
                            None
                        }
                        "Browser.downloadWillBegin" | "Page.downloadWillBegin" => {
                            guard.downloads.record_will_begin(&event.params);
                            None
                        }
                        "Browser.downloadProgress" | "Page.downloadProgress" => {
                            guard.downloads.record_progress(&event.params);
                            None
                        }
                        "Page.javascriptDialogOpening" => {
                            guard.dialogs.record_opening(&event.params)
                        }
                        "Page.javascriptDialogClosed" => {
                            guard.dialogs.record_closed();
                            None
                        }
                        "Tracing.dataCollected" => {
                            guard.trace.record_data_collected(&event.params);
                            None
                        }
                        "Tracing.tracingComplete" => {
                            guard.trace.record_complete();
                            trace_complete_notify.notify_waiters();
                            None
                        }
                        _ => None,
                    }
                };

                if let Some(policy) = auto_dialog_policy {
                    let accept = policy == DialogPolicy::Accept;
                    let target_sid = event.session_id.as_deref().or(session_id.as_deref());
                    if client
                        .post_handle_javascript_dialog(target_sid, accept)
                        .await
                        .is_ok()
                    {
                        if let Ok(mut guard) = state.lock() {
                            guard.dialogs.record_closed();
                        }
                    }
                }
            }
            Err(RecvError::Lagged(skipped)) => {
                if let Ok(mut guard) = state.lock() {
                    guard.console.record_dropped(skipped);
                    guard.network.record_dropped(skipped);
                }
            }
            Err(RecvError::Closed) => return,
        }
    }
}
