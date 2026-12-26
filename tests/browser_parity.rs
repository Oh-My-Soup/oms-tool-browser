//! Mock CDP WebSocket integration tests covering managed browser auto-launch, multimodal
//! `ImageRef` screenshots, rich CDP actions/selectors/waits, console & network ring buffers,
//! HAR export, cookies & `storage_state` redaction, confined downloads/uploads, JS dialogs,
//! device/geolocation/timezone emulation, ARIA snapshot diffing, screenshot diffing, CDP tracing,
//! accessibility audits, and `BrowserEvaluateTool` capability gating + bounded results.

#![forbid(unsafe_code)]

use std::{
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};

use base64::Engine as _;
use futures_util::{SinkExt, StreamExt};
use oms_contracts::{
    ApprovalSeverity, BlobRef, BranchId, CapabilitySpec, ContentBlock, ContentDigest,
    FsConstraints, LogicalCallId, NetworkProtocol, RedirectPolicy, RelativeResourcePath,
    ResourceHandleId, SecretHandleId, SessionId, ToolInvocation, ToolOutput, TurnId,
};
use oms_sdk::{
    CancelSignal, DenyAllHostCapProxy, ProgressReporter, SdkError, Tool, ToolExecutionContext,
};
#[cfg(unix)]
use oms_tool_browser::ManagedBrowserLauncher;
use oms_tool_browser::{
    BROWSER_EVAL_CAPABILITY_HANDLE, BROWSER_EVALUATE_TOOL_ID, BROWSER_NAV_CAPABILITY_HANDLE,
    BROWSER_STORAGE_STATE_EXPORT_OPERATION, BROWSER_STORAGE_STATE_IMPORT_OPERATION,
    BROWSER_STORAGE_STATE_SECRET_HANDLE, BROWSER_TOOL_ID, BrowserActionKind, BrowserEvaluateTool,
    BrowserMode, BrowserSecurityPolicy, BrowserSupervisor, BrowserTool, BrowserToolConfig,
    MAX_CONFINED_WRITE_BYTES, MAX_EVAL_EXPRESSION_BYTES, MAX_EVAL_RESULT_BYTES,
    MAX_STORAGE_STATE_FILE_BYTES, MAX_STORAGE_VALUE_BYTES, ManagedBrowserLaunchConfig,
    NormalizedOrigin, REDACTED_VALUE, SubresourceRule, canonicalize_confinement_root,
    classify_browser_action,
};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message;
use url::Url;

fn make_ctx(call_id: u64) -> ToolExecutionContext {
    ToolExecutionContext {
        host_caps: Arc::new(DenyAllHostCapProxy::new("unused in browser parity test")),
        progress: ProgressReporter::noop(LogicalCallId::new(call_id)),
        cancel: CancelSignal::never(),
        earlier_settled: oms_sdk::EarlierSettled::default(),
    }
}

fn make_invocation(
    call_id: u64,
    tool_id: &str,
    args: Value,
    granted_capabilities: Vec<CapabilitySpec>,
) -> ToolInvocation {
    ToolInvocation {
        logical_call_id: LogicalCallId::new(call_id),
        tool_id: tool_id.to_owned(),
        arguments_json: args,
        session_id: SessionId::initial(),
        branch_id: BranchId::initial(),
        turn_id: TurnId::initial(),
        binding: None,
        granted_capabilities,
    }
}

fn nav_cap(origin: &str) -> CapabilitySpec {
    CapabilitySpec::NetworkConnect {
        origin: origin.to_owned(),
        protocol: NetworkProtocol::Https,
        redirect_policy: RedirectPolicy::SameOriginOnly,
    }
}

fn process_cap(handle: &str) -> CapabilitySpec {
    CapabilitySpec::ProcessSpawn {
        allowed_program_handles: vec![ResourceHandleId::new(handle).expect("valid handle")],
        allow_network: true,
    }
}

/// The right to write `path`, or anywhere in the workspace.
fn workspace_write_cap(path: Option<&str>) -> CapabilitySpec {
    CapabilitySpec::FsWrite {
        root_handle: ResourceHandleId::new("workspace-root").expect("valid handle"),
        subpath: path.map(|path| RelativeResourcePath::parse(path).expect("valid path")),
        max_write_bytes: path.map(|_| MAX_CONFINED_WRITE_BYTES as u64),
    }
}

fn workspace_read_cap(path: &str) -> CapabilitySpec {
    CapabilitySpec::FsRead {
        root_handle: ResourceHandleId::new("workspace-root").expect("valid handle"),
        subpath: Some(RelativeResourcePath::parse(path).expect("valid path")),
        constraints: FsConstraints::default(),
    }
}

fn storage_state_secret_cap(origin: &str) -> CapabilitySpec {
    CapabilitySpec::SecretUse {
        secret_handle: SecretHandleId::new(BROWSER_STORAGE_STATE_SECRET_HANDLE)
            .expect("valid secret handle"),
        destination_origin: origin.to_owned(),
        operation: BROWSER_STORAGE_STATE_EXPORT_OPERATION.to_owned(),
    }
}

fn storage_state_import_secret_cap(origin: &str) -> CapabilitySpec {
    CapabilitySpec::SecretUse {
        secret_handle: SecretHandleId::new(BROWSER_STORAGE_STATE_SECRET_HANDLE)
            .expect("valid secret handle"),
        destination_origin: origin.to_owned(),
        operation: BROWSER_STORAGE_STATE_IMPORT_OPERATION.to_owned(),
    }
}

fn make_temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "oms-browser-parity-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |dur| dur.as_nanos())
    ));
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

/// Settings that start a program which announces `server`, like a browser that OMS starts does.
fn started_browser_config(server: &RichMockServer, folder: &Path) -> BrowserToolConfig {
    let ws_url = &server.ws_url;
    let (name, script) = if cfg!(windows) {
        let wait = r"%SystemRoot%\System32\ping.exe -n 60 127.0.0.1 >nul";
        (
            "browser.cmd",
            format!("@echo off\r\n>&2 echo DevTools listening on {ws_url}\r\n{wait}\r\n"),
        )
    } else {
        (
            "browser.sh",
            format!(
                "#!/bin/sh\nprintf 'DevTools listening on {ws_url}\\n' >&2\nexec tail -f /dev/null\n"
            ),
        )
    };
    let program = folder.join(name);
    fs::write(&program, script).expect("write browser script");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;

        fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).expect("chmod +x");
    }
    BrowserToolConfig::managed().with_launch_config(
        ManagedBrowserLaunchConfig::default()
            .with_executable_path(&program)
            .with_user_data_dir_root(folder),
    )
}

fn portal_policy() -> BrowserSecurityPolicy {
    BrowserSecurityPolicy::new()
        .with_allowed_origin("https://portal.example.com")
        .expect("origin")
}

async fn call(
    tool: &BrowserTool,
    arguments: Value,
    granted: &[CapabilitySpec],
) -> Result<ToolOutput, SdkError> {
    let invocation = make_invocation(1, BROWSER_TOOL_ID, arguments, granted.to_vec());
    tool.execute(invocation, make_ctx(1)).await
}

async fn open_portal(tool: &BrowserTool) -> ToolOutput {
    let arguments = json!({ "action": "open", "url": "https://portal.example.com/home" });
    call(tool, arguments, &portal_caps()).await.expect("open")
}

/// What the model sees of a result.
fn shown_text(output: &ToolOutput) -> &str {
    match output.content_blocks.first() {
        Some(ContentBlock::Text { text }) => text,
        other => panic!("expected text, got {other:?}"),
    }
}

fn synthetic_png(width: u32, height: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    out.extend_from_slice(&13u32.to_be_bytes());
    out.extend_from_slice(b"IHDR");
    out.extend_from_slice(&width.to_be_bytes());
    out.extend_from_slice(&height.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

// ============================================================================
// Rich Mock CDP WebSocket Server
// ============================================================================

#[derive(Debug, Default)]
struct RichMockState {
    commands: Vec<(String, Value)>,
    mouse_events: Vec<Value>,
    uploaded_files: Vec<Vec<String>>,
    cookies: Vec<Value>,
    handled_dialogs: Vec<Value>,
    eval_expressions: Vec<String>,
    eval_response_override: Option<String>,
    eval_exception_override: Option<String>,
    override_frame_url: Option<String>,
    switch_frame_url_on_locate: Option<String>,
    switch_frame_url_on_get_cookies: Option<String>,
    hit_test_blocker: Option<String>,
    write_storage_origin_override: Option<String>,
    last_write_storage_payload: Option<Value>,
    get_cookies_params: Vec<Value>,
    last_set_cookies_wire: Vec<Value>,
    last_delete_cookies_wire: Vec<Value>,
    detached_backend_node_ids: Vec<i64>,
    disconnected_backend_node_ids: Vec<i64>,
    screenshot_bytes: Vec<u8>,
    ax_nodes: Vec<Value>,
    dom_a11y_supplement: Value,
    /// Number of polls before `wait_for_selector` / `wait_for_text` becomes true.
    selector_ready_after_polls: usize,
    selector_poll_count: usize,
    text_ready_after_polls: usize,
    text_poll_count: usize,
    last_text_query: Option<Value>,
    local_storage: Vec<Value>,
    session_storage: Vec<Value>,
    trace_chunks: Vec<Value>,
    /// Queue of async CDP events pushed onto the next command reply.
    queued_events: Vec<Value>,
    /// Dialogs that the page shows one after the other. While one is open the browser does not
    /// answer `Page.getFrameTree`.
    open_dialogs: usize,
}

struct RichMockServer {
    ws_url: String,
    state: Arc<Mutex<RichMockState>>,
    task: tokio::task::JoinHandle<()>,
}

impl RichMockServer {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback rich mock CDP server");
        let addr = listener.local_addr().expect("local_addr");
        let ws_url = format!("ws://127.0.0.1:{}/devtools/browser/rich", addr.port());

        let initial = RichMockState {
            screenshot_bytes: synthetic_png(800, 600, b"initial-frame-pixels"),
            ax_nodes: default_ax_nodes("Status: Idle"),
            dom_a11y_supplement: json!({
                "has_lang": true,
                "duplicate_ids": [],
                "images_missing_alt": []
            }),
            cookies: vec![json!({
                "name": "session_token",
                "value": "ultra-secret-session-cookie-value",
                "domain": "portal.example.com",
                "path": "/",
                "httpOnly": true,
                "secure": true,
                "sameSite": "Strict"
            })],
            local_storage: vec![json!({ "name": "auth_state", "value": "secret-local-token" })],
            session_storage: vec![json!({ "name": "csrf", "value": "secret-csrf-token" })],
            trace_chunks: vec![
                json!({ "name": "NavigationStart", "ph": "R", "ts": 1000 }),
                json!({ "name": "FirstContentfulPaint", "ph": "R", "ts": 1250 }),
            ],
            ..RichMockState::default()
        };
        let state = Arc::new(Mutex::new(initial));
        let state_bg = Arc::clone(&state);

        let task = tokio::spawn(async move {
            let mut target_seq = 1u64;
            while let Ok((tcp_stream, _)) = listener.accept().await {
                let st = Arc::clone(&state_bg);
                let my_seq = target_seq;
                target_seq += 100;
                tokio::spawn(async move {
                    let Ok(ws) = tokio_tungstenite::accept_async(tcp_stream).await else {
                        return;
                    };
                    let (mut sink, mut stream) = ws.split();
                    let mut session_urls = std::collections::BTreeMap::<String, String>::new();
                    let mut local_seq = my_seq;

                    while let Some(Ok(msg)) = stream.next().await {
                        let Message::Text(txt) = msg else {
                            continue;
                        };
                        let Ok(req) = serde_json::from_str::<Value>(&txt) else {
                            continue;
                        };
                        let id = req.get("id").and_then(Value::as_u64).unwrap_or(0);
                        let method = req
                            .get("method")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_owned();
                        let params = req.get("params").cloned().unwrap_or(Value::Null);
                        let session_id = req
                            .get("sessionId")
                            .and_then(Value::as_str)
                            .map(str::to_owned);

                        let mut post_events = Vec::new();
                        let mut cdp_error: Option<Value> = None;
                        let result = {
                            let mut guard = st.lock().expect("mock state lock");
                            guard.commands.push((method.clone(), params.clone()));
                            let extra_events = std::mem::take(&mut guard.queued_events);
                            post_events.extend(extra_events);

                            if method == "Page.getFrameTree" && guard.open_dialogs > 0 {
                                continue;
                            }

                            match method.as_str() {
                                "Target.createTarget" => {
                                    let tid = format!("target-{local_seq}");
                                    local_seq += 1;
                                    json!({ "targetId": tid })
                                }
                                "Target.attachToTarget" => {
                                    let tid = params["targetId"].as_str().unwrap_or("target-1");
                                    json!({ "sessionId": format!("sess-{tid}") })
                                }
                                "Target.getTargets" => json!({ "targetInfos": [] }),
                                "Target.closeTarget" => json!({ "success": true }),
                                "Page.getFrameTree" => {
                                    let session_key = session_id.as_deref().unwrap_or("");
                                    let session_url = session_urls
                                        .get(session_key)
                                        .map_or("about:blank", String::as_str);
                                    let frame_url =
                                        guard.override_frame_url.as_deref().unwrap_or(session_url);
                                    json!({
                                        "frameTree": {
                                            "frame": { "id": "frame-main", "url": frame_url }
                                        }
                                    })
                                }
                                "Page.navigate" => {
                                    let url = params["url"].as_str().unwrap_or("").to_owned();
                                    let session_key =
                                        session_id.as_deref().unwrap_or("").to_owned();
                                    session_urls.insert(session_key, url.clone());
                                    let mut nav_ev = json!({
                                        "method": "Page.frameNavigated",
                                        "params": { "frame": { "id": "frame-main", "url": url } }
                                    });
                                    let mut load_ev = json!({
                                        "method": "Page.loadEventFired",
                                        "params": { "timestamp": 1.0 }
                                    });
                                    if let Some(sid) = &session_id {
                                        nav_ev["sessionId"] = json!(sid);
                                        load_ev["sessionId"] = json!(sid);
                                    }
                                    post_events.push(nav_ev);
                                    post_events.push(load_ev);
                                    json!({ "frameId": "frame-main" })
                                }
                                "Accessibility.getFullAXTree" => {
                                    json!({ "nodes": guard.ax_nodes })
                                }
                                "DOM.getDocument" => {
                                    json!({ "root": { "nodeId": 1, "backendNodeId": 1 } })
                                }
                                "Page.createIsolatedWorld" => json!({ "executionContextId": 9 }),
                                "DOM.resolveNode" => {
                                    let bid = params
                                        .get("backendNodeId")
                                        .and_then(Value::as_i64)
                                        .unwrap_or(1);
                                    if guard.detached_backend_node_ids.contains(&bid) {
                                        cdp_error = Some(json!({
                                            "code": -32000,
                                            "message": "No node with given id found"
                                        }));
                                        Value::Null
                                    } else {
                                        json!({
                                            "object": {
                                                "type": "object",
                                                "subtype": "node",
                                                "objectId": format!("obj-{bid}")
                                            }
                                        })
                                    }
                                }
                                "DOM.getContentQuads" => json!({
                                    "quads": [[100.0, 120.0, 220.0, 120.0, 220.0, 160.0, 100.0, 160.0]]
                                }),
                                "DOM.setFileInputFiles" => {
                                    let files: Vec<String> =
                                        params["files"].as_array().map_or_default(|arr| {
                                            arr.iter()
                                                .filter_map(Value::as_str)
                                                .map(str::to_owned)
                                                .collect()
                                        });
                                    guard.uploaded_files.push(files);
                                    json!({})
                                }
                                "Runtime.callFunctionOn" => {
                                    let decl = params["functionDeclaration"].as_str().unwrap_or("");
                                    let return_by_value =
                                        params["returnByValue"].as_bool().unwrap_or(true);
                                    if !return_by_value {
                                        // ISOLATED_FIND_NODE_HANDLE_FN
                                        json!({
                                            "result": {
                                                "type": "object",
                                                "subtype": "node",
                                                "objectId": "obj-rich-node"
                                            }
                                        })
                                    } else if decl.contains("scrollIntoView") {
                                        // ISOLATED_LOCATE_ELEMENT_FN
                                        if let Some(next_url) =
                                            guard.switch_frame_url_on_locate.take()
                                        {
                                            guard.override_frame_url = Some(next_url);
                                        }
                                        guard.selector_poll_count += 1;
                                        let ready = guard.selector_poll_count
                                            >= guard.selector_ready_after_polls;
                                        let spec = &params["arguments"][0]["value"];
                                        if ready && spec["css"] != "#never-exists" {
                                            let is_hidden = spec["css"] == "#hidden-element";
                                            json!({
                                                "result": {
                                                    "value": {
                                                        "found": true,
                                                        "visible": !is_hidden,
                                                        "tag": "button",
                                                        "role": "button",
                                                        "name": "Pay",
                                                        "x": 150.0,
                                                        "y": 200.0,
                                                        "width": 120.0,
                                                        "height": 40.0
                                                    }
                                                }
                                            })
                                        } else {
                                            json!({ "result": { "value": { "found": false } } })
                                        }
                                    } else if decl.contains("scopeSelector")
                                        || decl.contains("checkNodeText")
                                    {
                                        // ISOLATED_CONTAINS_TEXT_FN / ISOLATED_NODE_CONTAINS_TEXT_FN
                                        guard.text_poll_count += 1;
                                        let query_arg = params["arguments"][0]["value"].clone();
                                        let want_text =
                                            query_arg["text"].as_str().unwrap_or("").to_owned();
                                        guard.last_text_query = Some(query_arg);
                                        let ready = guard.text_poll_count
                                            >= guard.text_ready_after_polls
                                            && want_text != "NEVER_APPEARS";
                                        json!({
                                            "result": {
                                                "value": {
                                                    "found": ready,
                                                    "visible": ready
                                                }
                                            }
                                        })
                                    } else if decl.contains("select") && decl.contains("options") {
                                        // ISOLATED_SELECT_OPTION_FN
                                        let crit = &params["arguments"][0]["value"];
                                        let chosen = crit
                                            .get("value")
                                            .or_else(|| crit.get("label"))
                                            .and_then(Value::as_str)
                                            .unwrap_or("opt-0");
                                        json!({
                                            "result": {
                                                "value": {
                                                    "ok": true,
                                                    "selected": [{ "index": 0, "value": chosen, "label": chosen }]
                                                }
                                            }
                                        })
                                    } else if decl.contains("desiredChecked") {
                                        // ISOLATED_SET_CHECKED_FN
                                        let desired = params["arguments"][0]["value"]
                                            .as_bool()
                                            .unwrap_or(false);
                                        json!({
                                            "result": {
                                                "value": {
                                                    "ok": true,
                                                    "checked": desired,
                                                    "changed": true
                                                }
                                            }
                                        })
                                    } else if decl.contains("window.localStorage.setItem") {
                                        // ISOLATED_WRITE_STORAGE_FN
                                        let payload = params["arguments"][0]["value"].clone();
                                        guard.last_write_storage_payload = Some(payload.clone());
                                        if let Some(actual_origin) =
                                            guard.write_storage_origin_override.clone()
                                        {
                                            let expected =
                                                payload["expected_origin"].as_str().unwrap_or("");
                                            if actual_origin == expected {
                                                if let Some(arr) =
                                                    payload["local_storage"].as_array()
                                                {
                                                    guard.local_storage.clone_from(arr);
                                                }
                                                if let Some(arr) =
                                                    payload["session_storage"].as_array()
                                                {
                                                    guard.session_storage.clone_from(arr);
                                                }
                                                json!({ "result": { "value": { "ok": true } } })
                                            } else {
                                                json!({
                                                    "result": {
                                                        "value": {
                                                            "ok": false,
                                                            "mismatch": true,
                                                            "origin": actual_origin,
                                                            "expected_origin": expected,
                                                            "error": "live document origin does not match expected_origin"
                                                        }
                                                    }
                                                })
                                            }
                                        } else {
                                            if let Some(arr) = payload["local_storage"].as_array() {
                                                guard.local_storage.clone_from(arr);
                                            }
                                            if let Some(arr) = payload["session_storage"].as_array()
                                            {
                                                guard.session_storage.clone_from(arr);
                                            }
                                            json!({ "result": { "value": { "ok": true } } })
                                        }
                                    } else if decl.contains("window.localStorage") {
                                        // ISOLATED_READ_STORAGE_FN
                                        let session_key = session_id.as_deref().unwrap_or("");
                                        let session_url = session_urls
                                            .get(session_key)
                                            .map_or("about:blank", String::as_str);
                                        let frame_url = guard
                                            .override_frame_url
                                            .as_deref()
                                            .unwrap_or(session_url);
                                        let origin = NormalizedOrigin::parse(frame_url)
                                            .map(|norm| norm.as_str().to_owned())
                                            .ok();
                                        if let Some(live_origin) = origin {
                                            json!({
                                                "result": {
                                                    "value": {
                                                        "origin": live_origin,
                                                        "local_storage": guard.local_storage,
                                                        "session_storage": guard.session_storage
                                                    }
                                                }
                                            })
                                        } else {
                                            json!({ "result": { "value": Value::Null } })
                                        }
                                    } else if decl.contains("this.isConnected") {
                                        // ISOLATED_NODE_IS_CONNECTED_FN
                                        let oid = params["objectId"].as_str().unwrap_or("");
                                        let bid = oid
                                            .strip_prefix("obj-")
                                            .and_then(|raw| raw.parse::<i64>().ok())
                                            .unwrap_or(0);
                                        let connected =
                                            !guard.disconnected_backend_node_ids.contains(&bid);
                                        json!({ "result": { "value": connected } })
                                    } else if decl.contains("imagesMissingAlt") {
                                        // ISOLATED_DOM_A11Y_AUDIT_FN
                                        json!({
                                            "result": {
                                                "value": guard.dom_a11y_supplement
                                            }
                                        })
                                    } else {
                                        // HIT_TEST / ISOLATED_SELECTOR_HIT_TEST_FN
                                        if let Some(blocker) = &guard.hit_test_blocker {
                                            json!({ "result": { "value": blocker } })
                                        } else {
                                            json!({ "result": { "value": 0 } })
                                        }
                                    }
                                }
                                "Input.dispatchMouseEvent" => {
                                    guard.mouse_events.push(params);
                                    json!({})
                                }
                                "Runtime.evaluate" => {
                                    let expr =
                                        params["expression"].as_str().unwrap_or("").to_owned();
                                    guard.eval_expressions.push(expr.clone());
                                    if let Some(exc) = guard.eval_exception_override.clone() {
                                        json!({
                                            "result": { "type": "object", "subtype": "error" },
                                            "exceptionDetails": {
                                                "text": "Uncaught",
                                                "exception": {
                                                    "type": "string",
                                                    "description": exc
                                                }
                                            }
                                        })
                                    } else {
                                        let val = guard
                                            .eval_response_override
                                            .clone()
                                            .unwrap_or_else(|| format!("eval:{expr}"));
                                        json!({
                                            "result": {
                                                "type": "string",
                                                "value": val
                                            }
                                        })
                                    }
                                }
                                "Page.captureScreenshot" => {
                                    let b64 = base64::engine::general_purpose::STANDARD
                                        .encode(&guard.screenshot_bytes);
                                    json!({ "data": b64 })
                                }
                                "Network.getCookies" => {
                                    guard.get_cookies_params.push(params.clone());
                                    let matched = match params.get("urls").and_then(Value::as_array)
                                    {
                                        Some(urls) => guard
                                            .cookies
                                            .iter()
                                            .filter(|cookie| cookie_matches_any_url(cookie, urls))
                                            .cloned()
                                            .collect::<Vec<_>>(),
                                        None => guard.cookies.clone(),
                                    };
                                    if let Some(next_url) =
                                        guard.switch_frame_url_on_get_cookies.take()
                                    {
                                        guard.override_frame_url = Some(next_url);
                                    }
                                    json!({ "cookies": matched })
                                }
                                "Network.setCookies" => {
                                    if let Some(list) = params["cookies"].as_array() {
                                        guard.last_set_cookies_wire = list.clone();
                                        guard.cookies.extend(list.iter().cloned());
                                    }
                                    json!({})
                                }
                                "Network.deleteCookies" => {
                                    guard.last_delete_cookies_wire.push(params.clone());
                                    let target_name = params["name"].as_str().unwrap_or("");
                                    guard.cookies.retain(|cookie| {
                                        cookie["name"].as_str() != Some(target_name)
                                            || params
                                                .get("domain")
                                                .is_some_and(|domain| *domain != cookie["domain"])
                                    });
                                    json!({})
                                }
                                "Network.clearBrowserCookies" => {
                                    guard.cookies.clear();
                                    json!({})
                                }
                                "Page.handleJavaScriptDialog" => {
                                    guard.handled_dialogs.push(params);
                                    guard.open_dialogs = guard.open_dialogs.saturating_sub(1);
                                    if guard.open_dialogs > 0 {
                                        post_events.push(json!({
                                            "method": "Page.javascriptDialogOpening",
                                            "sessionId": session_id,
                                            "params": { "type": "alert", "message": "next one" }
                                        }));
                                    }
                                    json!({})
                                }
                                "Tracing.end" => {
                                    let chunks = guard.trace_chunks.clone();
                                    post_events.push(json!({
                                        "method": "Tracing.dataCollected",
                                        "params": { "value": chunks }
                                    }));
                                    post_events.push(json!({
                                        "method": "Tracing.tracingComplete",
                                        "params": {}
                                    }));
                                    json!({})
                                }
                                _ => json!({}),
                            }
                        };

                        let mut resp = if let Some(err) = cdp_error {
                            json!({ "id": id, "error": err })
                        } else {
                            json!({ "id": id, "result": result })
                        };
                        if let Some(sid) = &session_id {
                            resp["sessionId"] = json!(sid);
                        }
                        if sink
                            .send(Message::Text(resp.to_string().into()))
                            .await
                            .is_err()
                        {
                            break;
                        }
                        for ev in post_events {
                            if sink
                                .send(Message::Text(ev.to_string().into()))
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                    }
                });
            }
        });

        Self {
            ws_url,
            state,
            task,
        }
    }
}

impl Drop for RichMockServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn cookie_matches_any_url(cookie: &Value, urls: &[Value]) -> bool {
    let cookie_domain = cookie
        .get("domain")
        .and_then(Value::as_str)
        .map(str::to_ascii_lowercase)
        .or_else(|| {
            cookie
                .get("url")
                .and_then(Value::as_str)
                .and_then(|raw| Url::parse(raw).ok())
                .and_then(|parsed| parsed.host_str().map(str::to_ascii_lowercase))
        });
    let Some(raw_domain) = cookie_domain else {
        return false;
    };
    let bare_domain = raw_domain.trim_start_matches('.');
    let is_wildcard = raw_domain.starts_with('.');
    urls.iter().filter_map(Value::as_str).any(|raw_url| {
        let Ok(parsed) = Url::parse(raw_url) else {
            return false;
        };
        let Some(host) = parsed.host_str().map(str::to_ascii_lowercase) else {
            return false;
        };
        if host == bare_domain {
            return true;
        }
        is_wildcard && host.ends_with(&format!(".{bare_domain}"))
    })
}

fn default_ax_nodes(status_text: &str) -> Vec<Value> {
    vec![
        json!({
            "nodeId": "1",
            "ignored": false,
            "role": { "type": "role", "value": "RootWebArea" },
            "name": { "type": "string", "value": "OMS Portal" },
            "childIds": ["2", "3", "10"]
        }),
        json!({
            "nodeId": "10",
            "parentId": "1",
            "ignored": false,
            "role": { "type": "role", "value": "navigation" },
            "name": { "type": "string", "value": "Primary Navigation" },
            "childIds": ["11", "12", "13", "14"]
        }),
        json!({
            "nodeId": "11",
            "parentId": "10",
            "ignored": false,
            "role": { "type": "role", "value": "link" },
            "name": { "type": "string", "value": "Overview Dashboard" },
            "childIds": []
        }),
        json!({
            "nodeId": "12",
            "parentId": "10",
            "ignored": false,
            "role": { "type": "role", "value": "link" },
            "name": { "type": "string", "value": "Billing and Invoices" },
            "childIds": []
        }),
        json!({
            "nodeId": "13",
            "parentId": "10",
            "ignored": false,
            "role": { "type": "role", "value": "link" },
            "name": { "type": "string", "value": "Security Settings" },
            "childIds": []
        }),
        json!({
            "nodeId": "14",
            "parentId": "10",
            "ignored": false,
            "role": { "type": "role", "value": "link" },
            "name": { "type": "string", "value": "Audit Logs" },
            "childIds": []
        }),
        json!({
            "nodeId": "2",
            "parentId": "1",
            "ignored": false,
            "role": { "type": "role", "value": "main" },
            "childIds": ["4", "5", "6", "7", "8", "9"]
        }),
        json!({
            "nodeId": "3",
            "parentId": "1",
            "ignored": false,
            "role": { "type": "role", "value": "contentinfo" },
            "name": { "type": "string", "value": "Footer Copyright Notice" },
            "childIds": []
        }),
        json!({
            "nodeId": "4",
            "parentId": "2",
            "ignored": false,
            "role": { "type": "role", "value": "heading" },
            "name": { "type": "string", "value": "Checkout Summary" },
            "properties": [{ "name": "level", "value": { "type": "integer", "value": 1 } }],
            "childIds": []
        }),
        json!({
            "nodeId": "5",
            "parentId": "2",
            "ignored": false,
            "role": { "type": "role", "value": "button" },
            "name": { "type": "string", "value": "Pay Now" },
            "backendDOMNodeId": 201,
            "childIds": []
        }),
        json!({
            "nodeId": "6",
            "parentId": "2",
            "ignored": false,
            "role": { "type": "role", "value": "paragraph" },
            "name": { "type": "string", "value": status_text },
            "childIds": []
        }),
        json!({
            "nodeId": "7",
            "parentId": "2",
            "ignored": false,
            "role": { "type": "role", "value": "checkbox" },
            "name": { "type": "string", "value": "Accept Terms" },
            "backendDOMNodeId": 202,
            "childIds": []
        }),
        json!({
            "nodeId": "8",
            "parentId": "2",
            "ignored": false,
            "role": { "type": "role", "value": "paragraph" },
            "name": { "type": "string", "value": "Order subtotal calculated automatically" },
            "childIds": []
        }),
        json!({
            "nodeId": "9",
            "parentId": "2",
            "ignored": false,
            "role": { "type": "role", "value": "paragraph" },
            "name": { "type": "string", "value": "Receipt will be emailed after confirmation" },
            "childIds": []
        }),
    ]
}

fn portal_caps() -> Vec<CapabilitySpec> {
    vec![
        nav_cap("https://portal.example.com"),
        process_cap(BROWSER_NAV_CAPABILITY_HANDLE),
    ]
}

// ============================================================================
// Behavior-Named Integration Tests
// ============================================================================

#[cfg(unix)]
#[tokio::test]
async fn managed_browser_launcher_spawns_isolated_profile_binds_loopback_and_cleans_up_on_drop() {
    use std::os::unix::fs::PermissionsExt as _;

    let server = RichMockServer::start().await;
    let temp_root = make_temp_dir("managed-launch");
    let fake_chrome = temp_root.join("fake-chromium.sh");

    // Portable POSIX /bin/sh script (dash-safe): verifies --user-data-dir and --remote-debugging-port=0,
    // announces loopback CDP URL on stderr, and sleeps until killed.
    let script = format!(
        "#!/bin/sh\n\
         printf '%s\\n' \"$@\" > \"{args_file}\"\n\
         printf 'DevTools listening on {ws}\\n' >&2\n\
         exec tail -f /dev/null\n",
        args_file = temp_root.join("captured-args.txt").display(),
        ws = server.ws_url,
    );
    fs::write(&fake_chrome, script).expect("write fake chromium script");
    fs::set_permissions(&fake_chrome, fs::Permissions::from_mode(0o755)).expect("chmod +x");

    let launch_cfg = ManagedBrowserLaunchConfig::default()
        .with_executable_path(&fake_chrome)
        .with_mode(BrowserMode::Headless)
        .with_user_data_dir_root(&temp_root)
        .with_startup_timeout_ms(5_000);

    let config = BrowserToolConfig::managed()
        .with_launch_config(launch_cfg)
        .with_policy(
            BrowserSecurityPolicy::new()
                .with_allowed_origin("https://portal.example.com")
                .expect("valid origin"),
        );

    let mut supervisor = BrowserSupervisor::new(config);
    let summary = supervisor
        .open_tab(
            Some("auto"),
            Some("https://portal.example.com/home"),
            None,
            None,
            &[],
        )
        .await
        .expect("managed auto-launch must open tab without OMS_BROWSER_CDP_URL");
    assert_eq!(summary.url, "https://portal.example.com/home");
    assert_eq!(
        supervisor.managed_browser_ws_url(),
        Some(server.ws_url.as_str())
    );

    let captured_args =
        fs::read_to_string(temp_root.join("captured-args.txt")).expect("read captured args");
    assert!(captured_args.contains("--remote-debugging-address=127.0.0.1"));
    assert!(captured_args.contains("--remote-debugging-port=0"));
    assert!(captured_args.contains("--headless=new"));
    assert!(captured_args.contains("--user-data-dir="));

    let profile_dir = captured_args
        .lines()
        .find_map(|line| line.strip_prefix("--user-data-dir="))
        .map(PathBuf::from)
        .expect("captured user-data-dir arg");
    assert!(
        profile_dir.exists(),
        "isolated profile dir must exist while running"
    );

    // Switching headless -> visible cleanly tears down the managed launcher & cleans its profile dir.
    let mode_outcome = supervisor
        .apply_mode_change(BrowserMode::Visible)
        .await
        .expect("mode switch");
    assert_eq!(mode_outcome.current_mode, BrowserMode::Visible);
    assert!(supervisor.managed_browser_ws_url().is_none());
    assert!(
        !profile_dir.exists(),
        "isolated profile dir must be removed on managed shutdown"
    );

    // Direct launcher drop also cleans up isolated user-data-dir.
    let direct = ManagedBrowserLauncher::launch(
        ManagedBrowserLaunchConfig::default()
            .with_executable_path(&fake_chrome)
            .with_user_data_dir_root(&temp_root),
    )
    .await
    .expect("direct managed launch");
    let direct_profile = direct.user_data_dir().to_path_buf();
    assert!(direct_profile.exists());
    drop(direct);
    assert!(
        !direct_profile.exists(),
        "isolated profile dir must be removed automatically on drop"
    );

    drop(fs::remove_dir_all(&temp_root));
}

#[tokio::test]
async fn screenshot_emits_multimodal_image_ref_saves_confined_file_and_tracks_diff() {
    let server = RichMockServer::start().await;
    let workspace = make_temp_dir("screenshot");
    let stored = Arc::new(Mutex::new(Vec::new()));
    let store = Arc::clone(&stored);
    let tool = BrowserTool::new(
        BrowserToolConfig::new(&server.ws_url)
            .with_workspace_root(&workspace)
            .with_policy(portal_policy()),
    )
    .with_image_blob_recorder(Arc::new(move |blob_ref, media_type, bytes| {
        store
            .lock()
            .expect("lock")
            .push((blob_ref.clone(), media_type.to_owned(), bytes.to_vec()));
        Ok(())
    }));
    let mut caps = portal_caps();
    caps.push(workspace_write_cap(None));

    tool.execute(
        make_invocation(
            1,
            BROWSER_TOOL_ID,
            json!({ "action": "open", "url": "https://portal.example.com/checkout" }),
            caps.clone(),
        ),
        make_ctx(1),
    )
    .await
    .expect("open");

    let shot_one = tool
        .execute(
            make_invocation(
                2,
                BROWSER_TOOL_ID,
                json!({
                    "action": "screenshot",
                    "save_path": "captures/first.png",
                    "diff": true
                }),
                caps.clone(),
            ),
            make_ctx(2),
        )
        .await
        .expect("screenshot with ImageRef and confined save");

    let expected_bytes = synthetic_png(800, 600, b"initial-frame-pixels");
    let expected_digest = ContentDigest::sha256_of(&expected_bytes);
    let expected_blob = BlobRef::from_sha256_digest(&expected_digest);

    // Emits real ContentBlock::ImageRef + ToolArtifact with SHA-256 content digest and parsed dimensions!
    assert_eq!(shot_one.content_blocks.len(), 2);
    assert_eq!(
        shot_one.content_blocks[1],
        ContentBlock::ImageRef {
            blob_ref: expected_blob.clone(),
            media_type: "image/png".to_owned(),
        }
    );
    assert_eq!(shot_one.artifacts.len(), 1);
    assert_eq!(shot_one.artifacts[0].blob_ref, expected_blob);
    assert_eq!(shot_one.artifacts[0].digest, expected_digest);
    // The host has the bytes that the reference stands for, so that the model can see them.
    assert_eq!(
        *stored.lock().expect("lock"),
        vec![(
            expected_blob,
            "image/png".to_owned(),
            expected_bytes.clone()
        )]
    );
    assert_eq!(shot_one.details_json["width"], 800);
    assert_eq!(shot_one.details_json["height"], 600);
    assert_eq!(shot_one.details_json["diff"]["changed"], true);
    assert_eq!(shot_one.details_json["diff"]["revision"], 1);

    let saved = workspace.join("captures/first.png");
    assert_eq!(fs::read(&saved).expect("read saved png"), expected_bytes);

    // Path traversal on screenshot save fails closed.
    let escape_err = tool
        .execute(
            make_invocation(
                3,
                BROWSER_TOOL_ID,
                json!({ "action": "screenshot", "save_path": "../escape.png" }),
                caps.clone(),
            ),
            make_ctx(3),
        )
        .await
        .expect_err("path traversal must fail closed");
    assert!(matches!(escape_err, SdkError::InvalidArgument(_)));

    // Identical second capture reports unchanged diff; updated PNG reports changed diff.
    let unchanged = tool
        .execute(
            make_invocation(
                4,
                BROWSER_TOOL_ID,
                json!({ "action": "screenshot_diff" }),
                caps.clone(),
            ),
            make_ctx(4),
        )
        .await
        .expect("unchanged diff");
    assert_eq!(unchanged.details_json["diff"]["changed"], false);
    assert_eq!(unchanged.details_json["diff"]["revision"], 1);

    server.state.lock().expect("lock").screenshot_bytes =
        synthetic_png(800, 600, b"mutated-frame-pixels");
    let changed = tool
        .execute(
            make_invocation(
                5,
                BROWSER_TOOL_ID,
                json!({ "action": "screenshot_diff" }),
                caps,
            ),
            make_ctx(5),
        )
        .await
        .expect("changed diff");
    assert_eq!(changed.details_json["diff"]["changed"], true);
    assert_eq!(changed.details_json["diff"]["revision"], 2);
    assert!(changed.details_json["diff"]["diff_ratio"].as_f64().unwrap() > 0.0);

    drop(fs::remove_dir_all(&workspace));
}

#[tokio::test]
async fn screenshot_with_a_path_declares_a_write_and_replaces_files_only_on_request() {
    let server = RichMockServer::start().await;
    let workspace = make_temp_dir("screenshot-write");
    fs::write(workspace.join("main.rs"), b"fn main() {}").expect("write source file");
    let tool = BrowserTool::new(
        BrowserToolConfig::new(&server.ws_url)
            .with_workspace_root(&workspace)
            .with_policy(portal_policy()),
    );
    open_portal(&tool).await;

    let arguments = json!({ "action": "screenshot", "save_path": "main.rs" });
    let declared = tool
        .invocation_capabilities(&arguments)
        .expect("capabilities");
    assert!(
        declared.contains(&workspace_write_cap(Some("main.rs"))),
        "{declared:?}"
    );

    let not_granted = call(&tool, arguments.clone(), &portal_caps()).await;
    assert!(
        matches!(not_granted, Err(SdkError::CapabilityDenied(_))),
        "{not_granted:?}"
    );
    let other_file = [portal_caps(), vec![workspace_write_cap(Some("main"))]].concat();
    let wrong_grant = call(&tool, arguments.clone(), &other_file).await;
    assert!(
        matches!(wrong_grant, Err(SdkError::CapabilityDenied(_))),
        "{wrong_grant:?}"
    );
    let existing = call(&tool, arguments, &declared).await;
    assert!(
        matches!(&existing, Err(SdkError::InvalidArgument(message)) if message.contains("already exists")),
        "{existing:?}"
    );
    assert_eq!(
        fs::read(workspace.join("main.rs")).expect("read"),
        b"fn main() {}"
    );

    let replaced = json!({ "action": "screenshot", "save_path": "main.rs", "overwrite": true });
    let output = call(&tool, replaced, &declared).await.expect("overwrite");
    assert_eq!(
        fs::read(workspace.join("main.rs")).expect("read"),
        synthetic_png(800, 600, b"initial-frame-pixels")
    );
    // Nothing stores the image here, so the result must not refer to one.
    assert_eq!(output.content_blocks.len(), 1);
    assert!(shown_text(&output).contains("The image is not shown"));

    drop(fs::remove_dir_all(&workspace));
}

#[tokio::test]
async fn trace_that_cannot_be_saved_keeps_running() {
    let server = RichMockServer::start().await;
    let workspace = make_temp_dir("trace-exists");
    fs::write(workspace.join("old.json"), b"{}").expect("write old trace");
    let tool = BrowserTool::new(
        BrowserToolConfig::new(&server.ws_url)
            .with_workspace_root(&workspace)
            .with_policy(portal_policy()),
    );
    open_portal(&tool).await;
    let caps = [portal_caps(), vec![workspace_write_cap(None)]].concat();
    call(&tool, json!({ "action": "trace_start" }), &caps)
        .await
        .expect("trace_start");

    let taken = json!({ "action": "trace_stop", "save_path": "old.json" });
    call(&tool, taken, &caps)
        .await
        .expect_err("an existing file is not replaced");
    let free = json!({ "action": "trace_stop", "save_path": "new.json" });
    let stopped = call(&tool, free, &caps).await.expect("trace_stop");

    assert_eq!(stopped.details_json["event_count"], 2);
    assert!(workspace.join("new.json").exists());

    drop(fs::remove_dir_all(&workspace));
}

#[tokio::test]
async fn rich_cdp_actions_selectors_confined_uploads_and_bounded_waits_work() {
    let server = RichMockServer::start().await;
    let workspace = make_temp_dir("rich-actions");
    let sample_file = workspace.join("docs/invoice.txt");
    fs::create_dir_all(sample_file.parent().expect("parent")).expect("mkdir");
    fs::write(&sample_file, b"invoice-body").expect("write upload file");

    let tool = BrowserTool::new(
        BrowserToolConfig::new(&server.ws_url)
            .with_workspace_root(&workspace)
            .with_policy(
                BrowserSecurityPolicy::new()
                    .with_allowed_origin("https://portal.example.com")
                    .expect("origin"),
            ),
    );
    let mut caps = portal_caps();
    let upload = json!({
        "action": "upload_file",
        "selector": "input[type=\"file\"]",
        "files": ["docs/invoice.txt"]
    });

    tool.execute(
        make_invocation(
            1,
            BROWSER_TOOL_ID,
            json!({ "action": "open", "url": "https://portal.example.com/form" }),
            caps.clone(),
        ),
        make_ctx(1),
    )
    .await
    .expect("open");

    // Hover using role selector
    let hover = tool
        .execute(
            make_invocation(
                2,
                BROWSER_TOOL_ID,
                json!({ "action": "hover", "selector": "role=button[name=\"Pay\" exact]" }),
                caps.clone(),
            ),
            make_ctx(2),
        )
        .await
        .expect("hover");
    assert_eq!(hover.details_json["x"], 210.0);
    assert_eq!(hover.details_json["y"], 220.0);

    // Drag with stepped interpolation across iframe selector -> coordinates
    let drag = tool
        .execute(
            make_invocation(
                3,
                BROWSER_TOOL_ID,
                json!({
                    "action": "drag",
                    "from_selector": "iframe#checkout >> text=\"Pay\"",
                    "to_x": 400.0,
                    "to_y": 350.0,
                    "steps": 4
                }),
                caps.clone(),
            ),
            make_ctx(3),
        )
        .await
        .expect("drag");
    assert_eq!(drag.details_json["steps"], 4);

    // Wheel scroll
    let scroll = tool
        .execute(
            make_invocation(
                4,
                BROWSER_TOOL_ID,
                json!({ "action": "scroll", "delta_x": 0.0, "delta_y": 360.0 }),
                caps.clone(),
            ),
            make_ctx(4),
        )
        .await
        .expect("scroll");
    assert_eq!(scroll.details_json["delta_y"], 360.0);

    // Select option & set checked
    let selected = tool
        .execute(
            make_invocation(
                5,
                BROWSER_TOOL_ID,
                json!({ "action": "select_option", "selector": "select#plan", "value": "pro" }),
                caps.clone(),
            ),
            make_ctx(5),
        )
        .await
        .expect("select_option");
    assert_eq!(selected.details_json["selected"][0]["value"], "pro");

    let checked = tool
        .execute(
            make_invocation(
                6,
                BROWSER_TOOL_ID,
                json!({ "action": "set_checked", "selector": "input[type=\"checkbox\"]", "checked": true }),
                caps.clone(),
            ),
            make_ctx(6),
        )
        .await
        .expect("set_checked");
    assert_eq!(checked.details_json["checked"], true);

    // Workspace-confined file upload succeeds; traversal outside workspace fails closed before CDP!
    let not_granted = call(&tool, upload.clone(), &caps).await;
    assert!(
        matches!(not_granted, Err(SdkError::CapabilityDenied(_))),
        "{not_granted:?}"
    );
    let declared = tool.invocation_capabilities(&upload).expect("capabilities");
    assert!(
        declared.contains(&workspace_read_cap("docs/invoice.txt")),
        "{declared:?}"
    );
    caps = declared;
    let uploaded = call(&tool, upload, &caps)
        .await
        .expect("confined upload_file");
    assert_eq!(
        uploaded.details_json["uploaded_files"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    let traversal_err = tool
        .execute(
            make_invocation(
                8,
                BROWSER_TOOL_ID,
                json!({
                    "action": "upload_file",
                    "selector": "input[type=\"file\"]",
                    "files": ["../etc/passwd"]
                }),
                caps.clone(),
            ),
            make_ctx(8),
        )
        .await
        .expect_err("traversal upload must fail closed");
    assert!(matches!(traversal_err, SdkError::InvalidArgument(_)));
    assert_eq!(server.state.lock().expect("lock").uploaded_files.len(), 1);

    // Bounded wait_for_selector & wait_for_text succeed after polling and fail cleanly on timeout.
    {
        let mut guard = server.state.lock().expect("lock");
        guard.selector_poll_count = 0;
        guard.selector_ready_after_polls = 2;
        guard.text_poll_count = 0;
        guard.text_ready_after_polls = 2;
    }
    tool.execute(
        make_invocation(
            9,
            BROWSER_TOOL_ID,
            json!({
                "action": "wait_for_selector",
                "selector": "css=button.ready",
                "state": "visible",
                "timeout_ms": 2000
            }),
            caps.clone(),
        ),
        make_ctx(9),
    )
    .await
    .expect("wait_for_selector succeeds");

    let sel_timeout = tool
        .execute(
            make_invocation(
                10,
                BROWSER_TOOL_ID,
                json!({
                    "action": "wait_for_selector",
                    "selector": "css=#never-exists",
                    "timeout_ms": 120
                }),
                caps.clone(),
            ),
            make_ctx(10),
        )
        .await
        .expect_err("missing selector times out");
    assert!(matches!(sel_timeout, SdkError::TimedOut(_)));

    tool.execute(
        make_invocation(
            11,
            BROWSER_TOOL_ID,
            json!({
                "action": "wait_for_text",
                "text": "Order Confirmed",
                "timeout_ms": 2000
            }),
            caps.clone(),
        ),
        make_ctx(11),
    )
    .await
    .expect("wait_for_text succeeds");

    let text_timeout = tool
        .execute(
            make_invocation(
                12,
                BROWSER_TOOL_ID,
                json!({
                    "action": "wait_for_text",
                    "text": "NEVER_APPEARS",
                    "timeout_ms": 120
                }),
                caps,
            ),
            make_ctx(12),
        )
        .await
        .expect_err("missing text times out");
    assert!(matches!(text_timeout, SdkError::TimedOut(_)));

    let mouse_types: Vec<&str> = server
        .state
        .lock()
        .expect("lock")
        .mouse_events
        .iter()
        .filter_map(|ev| ev["type"].as_str())
        .map(|val| match val {
            "mouseMoved" => "mouseMoved",
            "mousePressed" => "mousePressed",
            "mouseReleased" => "mouseReleased",
            "mouseWheel" => "mouseWheel",
            _ => "other",
        })
        .collect();
    assert!(mouse_types.contains(&"mouseMoved"));
    assert!(mouse_types.contains(&"mousePressed"));
    assert!(mouse_types.contains(&"mouseReleased"));
    assert!(mouse_types.contains(&"mouseWheel"));

    drop(fs::remove_dir_all(&workspace));
}

#[tokio::test]
async fn console_network_har_cookies_storage_downloads_dialogs_emulation_tracing_diffs_and_a11y() {
    let server = RichMockServer::start().await;
    let workspace = make_temp_dir("telemetry-suite");
    let browser_folder = make_temp_dir("telemetry-browser");
    // Created on first use.
    let private_storage = browser_folder.join("browser-state");
    let tool = BrowserTool::new(
        started_browser_config(&server, &browser_folder)
            .with_workspace_root(&workspace)
            .with_storage_state_dir(&private_storage)
            .with_policy(portal_policy()),
    );
    let mut caps = portal_caps();
    caps.push(workspace_write_cap(None));
    let mut export_caps = caps.clone();
    export_caps.push(storage_state_secret_cap("https://portal.example.com"));

    let opened = tool
        .execute(
            make_invocation(
                1,
                BROWSER_TOOL_ID,
                json!({ "action": "open", "url": "https://portal.example.com/dashboard" }),
                caps.clone(),
            ),
            make_ctx(1),
        )
        .await
        .expect("open");
    let session = opened.details_json["session_id"].clone();

    // Configure confined download directory, then queue console, network, download, and dialog CDP events.
    let dl_cfg = tool
        .execute(
            make_invocation(
                2,
                BROWSER_TOOL_ID,
                json!({ "action": "downloads", "operation": "set_dir", "path": "dl" }),
                caps.clone(),
            ),
            make_ctx(2),
        )
        .await
        .expect("set confined download dir");
    assert!(
        dl_cfg.details_json["download_dir"]
            .as_str()
            .unwrap()
            .ends_with("dl")
    );

    {
        let mut guard = server.state.lock().expect("lock");
        guard.queued_events.extend([
            json!({
                "method": "Runtime.consoleAPICalled",
                "sessionId": session,
                "params": {
                    "type": "warning",
                    "args": [{ "type": "string", "value": "deprecated-api" }]
                }
            }),
            json!({
                "method": "Network.requestWillBeSent",
                "sessionId": session,
                "params": {
                    "requestId": "r1",
                    "timestamp": 10.0,
                    "type": "XHR",
                    "request": {
                        "url": "https://portal.example.com/api/me",
                        "method": "GET",
                        "headers": {
                            "Authorization": "Bearer secret-api-jwt",
                            "Cookie": "sid=secret-cookie",
                            "Accept": "application/json"
                        }
                    }
                }
            }),
            json!({
                "method": "Network.responseReceived",
                "sessionId": session,
                "params": {
                    "requestId": "r1",
                    "response": {
                        "status": 200,
                        "statusText": "OK",
                        "mimeType": "application/json",
                        "headers": { "Set-Cookie": "sid=new-secret" }
                    }
                }
            }),
            json!({
                "method": "Network.loadingFinished",
                "sessionId": session,
                "params": { "requestId": "r1", "timestamp": 10.1, "encodedDataLength": 256.0 }
            }),
            json!({
                "method": "Browser.downloadWillBegin",
                "params": {
                    "guid": "dl-1",
                    "url": "https://portal.example.com/report.csv",
                    "suggestedFilename": "../../report.csv"
                }
            }),
            json!({
                "method": "Browser.downloadProgress",
                "params": {
                    "guid": "dl-1",
                    "state": "completed",
                    "totalBytes": 128.0,
                    "receivedBytes": 128.0
                }
            }),
            json!({
                "method": "Page.javascriptDialogOpening",
                "sessionId": session,
                "params": {
                    "type": "prompt",
                    "message": "Enter confirmation code",
                    "url": "https://portal.example.com/dashboard",
                    "defaultPrompt": "1234"
                }
            }),
        ]);
    }

    // Trigger one command so the mock server flushes queued CDP events, then wait deterministically
    // for background telemetry ingestion (no flaky fixed sleeps on slow CI runners).
    let _ = tool
        .execute(
            make_invocation(
                3,
                BROWSER_TOOL_ID,
                json!({ "action": "snapshot_diff" }),
                caps.clone(),
            ),
            make_ctx(3),
        )
        .await
        .expect("initial snapshot_diff");
    let ingest_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        let dlg = tool
            .execute(
                make_invocation(
                    30,
                    BROWSER_TOOL_ID,
                    json!({ "action": "dialog" }),
                    caps.clone(),
                ),
                make_ctx(30),
            )
            .await
            .expect("poll dialog ingestion");
        if dlg.details_json["open"] == true {
            break;
        }
        assert!(
            tokio::time::Instant::now() < ingest_deadline,
            "telemetry did not ingest queued CDP events within deadline"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // 1. Console & Network ring buffers + HAR export (with sensitive header redaction)
    let console = tool
        .execute(
            make_invocation(
                4,
                BROWSER_TOOL_ID,
                json!({ "action": "console", "level": "warn" }),
                caps.clone(),
            ),
            make_ctx(4),
        )
        .await
        .expect("console");
    assert_eq!(console.details_json["entries"][0]["text"], "deprecated-api");
    let console_text = shown_text(&console);
    assert!(
        console_text.contains("warn: deprecated-api"),
        "{console_text}"
    );

    let net = tool
        .execute(
            make_invocation(
                5,
                BROWSER_TOOL_ID,
                json!({ "action": "network", "status": 200 }),
                caps.clone(),
            ),
            make_ctx(5),
        )
        .await
        .expect("network");
    let net_json = net.details_json.to_string();
    assert!(!net_json.contains("secret-api-jwt"));
    assert!(!net_json.contains("secret-cookie"));
    assert!(!net_json.contains("new-secret"));
    assert!(net_json.contains(REDACTED_VALUE));
    let net_text = shown_text(&net);
    assert!(
        net_text.contains("GET https://portal.example.com/api/me -> 200 (XHR, application/json"),
        "{net_text}"
    );

    let har = tool
        .execute(
            make_invocation(
                6,
                BROWSER_TOOL_ID,
                json!({ "action": "har", "save_path": "exports/session.har" }),
                caps.clone(),
            ),
            make_ctx(6),
        )
        .await
        .expect("har export");
    assert_eq!(har.details_json["har"]["log"]["version"], "1.2");
    assert_eq!(har.details_json["entry_count"], 1);
    let har_disk = fs::read_to_string(workspace.join("exports/session.har")).expect("read har");
    assert!(!har_disk.contains("secret-api-jwt"));
    assert!(!har_disk.contains("new-secret"));

    // 2. Cookies & storage_state export/import (strict redaction in text/logs)
    let cookies_out = tool
        .execute(
            make_invocation(
                7,
                BROWSER_TOOL_ID,
                json!({ "action": "cookies", "operation": "get" }),
                caps.clone(),
            ),
            make_ctx(7),
        )
        .await
        .expect("get cookies");
    let cookies_text = format!(
        "{:?} {}",
        cookies_out.content_blocks, cookies_out.details_json
    );
    assert!(!cookies_text.contains("ultra-secret-session-cookie-value"));
    assert!(cookies_text.contains(REDACTED_VALUE));

    let export_state = tool
        .execute(
            make_invocation(
                8,
                BROWSER_TOOL_ID,
                json!({
                    "action": "storage_state",
                    "operation": "export",
                    "path": "exports/state.json"
                }),
                export_caps,
            ),
            make_ctx(8),
        )
        .await
        .expect("export storage_state with SecretUse and private storage_state_dir");
    let export_text = format!(
        "{:?} {}",
        export_state.content_blocks, export_state.details_json
    );
    assert!(!export_text.contains("ultra-secret-session-cookie-value"));
    assert!(!export_text.contains("secret-local-token"));
    assert!(
        !workspace.join("exports/state.json").exists(),
        "raw storage_state must never be written into workspace_root"
    );
    assert!(private_storage.join("exports/state.json").exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = fs::metadata(private_storage.join("exports/state.json"))
            .expect("private state metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    let mut import_caps = caps.clone();
    import_caps.push(storage_state_import_secret_cap(
        "https://portal.example.com",
    ));
    let import_state = tool
        .execute(
            make_invocation(
                9,
                BROWSER_TOOL_ID,
                json!({
                    "action": "storage_state",
                    "operation": "import",
                    "path": "exports/state.json",
                    "clear": true
                }),
                import_caps,
            ),
            make_ctx(9),
        )
        .await
        .expect("import storage_state from confined file");
    assert_eq!(import_state.details_json["cookies_imported"], 1);
    assert_eq!(
        import_state.details_json["loaded_origins"],
        json!(["https://portal.example.com"])
    );

    // Cookie set targeting ungranted origin fails closed!
    let bad_cookie = tool
        .execute(
            make_invocation(
                10,
                BROWSER_TOOL_ID,
                json!({
                    "action": "cookies",
                    "operation": "set",
                    "cookies": [{
                        "name": "evil",
                        "value": "x",
                        "url": "https://evil.example.net/"
                    }]
                }),
                caps.clone(),
            ),
            make_ctx(10),
        )
        .await
        .expect_err("ungranted cookie domain must be denied");
    assert!(matches!(bad_cookie, SdkError::CapabilityDenied(_)));

    // 3. Downloads tracking sanitized strictly inside confined dir
    let dl_list = tool
        .execute(
            make_invocation(
                11,
                BROWSER_TOOL_ID,
                json!({ "action": "downloads", "operation": "list" }),
                caps.clone(),
            ),
            make_ctx(11),
        )
        .await
        .expect("list downloads");
    assert_eq!(
        dl_list.details_json["downloads"][0]["suggested_filename"],
        "report.csv"
    );
    assert_eq!(dl_list.details_json["downloads"][0]["state"], "completed");
    let confined_dl = Path::new(
        dl_list.details_json["downloads"][0]["confined_path"]
            .as_str()
            .expect("confined_path"),
    );
    assert!(
        confined_dl
            .starts_with(canonicalize_confinement_root(&workspace).expect("canon workspace"))
    );
    let dl_text = shown_text(&dl_list);
    assert!(
        dl_text.contains("report.csv: completed, 128 of 128 bytes"),
        "{dl_text}"
    );

    // 4. JS dialog inspect + accept with prompt_text + auto policy
    let dlg_state = tool
        .execute(
            make_invocation(
                12,
                BROWSER_TOOL_ID,
                json!({ "action": "dialog" }),
                caps.clone(),
            ),
            make_ctx(12),
        )
        .await
        .expect("dialog state");
    assert_eq!(dlg_state.details_json["open"], true);
    assert_eq!(dlg_state.details_json["dialog_type"], "prompt");
    let dialog_text = shown_text(&dlg_state);
    assert!(
        dialog_text.contains("prompt \"Enter confirmation code\""),
        "{dialog_text}"
    );

    tool.execute(
        make_invocation(
            13,
            BROWSER_TOOL_ID,
            json!({ "action": "dialog", "accept": true, "prompt_text": "9999" }),
            caps.clone(),
        ),
        make_ctx(13),
    )
    .await
    .expect("accept dialog");
    assert_eq!(
        server.state.lock().expect("lock").handled_dialogs[0],
        json!({ "accept": true, "promptText": "9999" })
    );

    // Enable auto-dismiss policy and verify an incoming confirm dialog is automatically dismissed!
    tool.execute(
        make_invocation(
            131,
            BROWSER_TOOL_ID,
            json!({ "action": "dialog", "dialog_policy": "dismiss" }),
            caps.clone(),
        ),
        make_ctx(131),
    )
    .await
    .expect("set auto-dismiss dialog policy");
    server
        .state
        .lock()
        .expect("lock")
        .queued_events
        .push(json!({
            "method": "Page.javascriptDialogOpening",
            "sessionId": session,
            "params": {
                "type": "confirm",
                "message": "Leave page?",
                "url": "https://portal.example.com/dashboard"
            }
        }));
    let _ = tool
        .execute(
            make_invocation(
                132,
                BROWSER_TOOL_ID,
                json!({ "action": "console" }),
                caps.clone(),
            ),
            make_ctx(132),
        )
        .await
        .expect("flush dialog event");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        let handled = server.state.lock().expect("lock").handled_dialogs.clone();
        if handled.last() == Some(&json!({ "accept": false })) {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "expected auto-dismissed dialog; handled_dialogs={handled:?}, recent_commands={:?}",
            server
                .state
                .lock()
                .expect("lock")
                .commands
                .iter()
                .rev()
                .take(8)
                .collect::<Vec<_>>()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // 5. Device, geolocation, timezone, locale, dark mode, offline emulation
    let emu = tool
        .execute(
            make_invocation(
                14,
                BROWSER_TOOL_ID,
                json!({
                    "action": "emulate",
                    "device": "iPhone 14",
                    "geolocation": { "latitude": 48.8566, "longitude": 2.3522, "accuracy": 10.0 },
                    "timezone_id": "Europe/Paris",
                    "locale": "fr-FR",
                    "color_scheme": "dark",
                    "reduced_motion": true,
                    "offline": true
                }),
                caps.clone(),
            ),
            make_ctx(14),
        )
        .await
        .expect("emulate");
    assert_eq!(emu.details_json["device"], "iPhone 14");
    assert_eq!(emu.details_json["timezone_id"], "Europe/Paris");
    {
        let guard = server.state.lock().expect("lock");
        let methods: Vec<&str> = guard
            .commands
            .iter()
            .map(|(method, _)| method.as_str())
            .collect();
        for expected in [
            "Emulation.setDeviceMetricsOverride",
            "Emulation.setUserAgentOverride",
            "Emulation.setGeolocationOverride",
            "Emulation.setTimezoneOverride",
            "Emulation.setLocaleOverride",
            "Emulation.setEmulatedMedia",
            "Network.emulateNetworkConditions",
        ] {
            assert!(
                methods.contains(&expected),
                "missing CDP method `{expected}`"
            );
        }
    }

    // 6. ARIA snapshot diffing: unchanged then delta after page mutation
    let unchanged = tool
        .execute(
            make_invocation(
                15,
                BROWSER_TOOL_ID,
                json!({ "action": "snapshot", "diff": true }),
                caps.clone(),
            ),
            make_ctx(15),
        )
        .await
        .expect("unchanged snapshot diff");
    assert_eq!(unchanged.details_json["diff"]["status"], "unchanged");

    server.state.lock().expect("lock").ax_nodes = default_ax_nodes("Status: Complete");
    let delta = tool
        .execute(
            make_invocation(
                16,
                BROWSER_TOOL_ID,
                json!({ "action": "snapshot_diff" }),
                caps.clone(),
            ),
            make_ctx(16),
        )
        .await
        .expect("delta snapshot diff");
    assert_eq!(delta.details_json["diff"]["status"], "delta");
    assert_eq!(delta.details_json["diff"]["revision"], 2);
    assert!(
        delta.details_json["diff"]["delta"]
            .as_str()
            .unwrap()
            .contains("+    - paragraph \"Status: Complete\"")
    );

    // 7. CDP tracing start/stop with confined file save
    tool.execute(
        make_invocation(
            17,
            BROWSER_TOOL_ID,
            json!({ "action": "trace_start", "screenshots": true }),
            caps.clone(),
        ),
        make_ctx(17),
    )
    .await
    .expect("trace_start");

    let trace_stop = tool
        .execute(
            make_invocation(
                18,
                BROWSER_TOOL_ID,
                json!({ "action": "trace_stop", "save_path": "traces/perf.json" }),
                caps.clone(),
            ),
            make_ctx(18),
        )
        .await
        .expect("trace_stop");
    assert_eq!(trace_stop.details_json["event_count"], 2);
    let saved_trace: Value = serde_json::from_str(
        &fs::read_to_string(workspace.join("traces/perf.json")).expect("read trace file"),
    )
    .expect("valid trace JSON");
    assert_eq!(saved_trace["traceEvents"].as_array().unwrap().len(), 2);

    // 8. A11y audit: clean page passes, degraded page reports specific WCAG findings
    let clean_audit = tool
        .execute(
            make_invocation(
                19,
                BROWSER_TOOL_ID,
                json!({ "action": "a11y_audit" }),
                caps.clone(),
            ),
            make_ctx(19),
        )
        .await
        .expect("clean a11y audit");
    assert_eq!(clean_audit.details_json["counts"]["violations"], 0);

    {
        let mut guard = server.state.lock().expect("lock");
        guard.ax_nodes = vec![
            json!({
                "nodeId": "1",
                "ignored": false,
                "role": { "type": "role", "value": "RootWebArea" },
                "name": { "type": "string", "value": "" },
                "childIds": ["2"]
            }),
            json!({
                "nodeId": "2",
                "parentId": "1",
                "ignored": false,
                "role": { "type": "role", "value": "button" },
                "name": { "type": "string", "value": "" },
                "childIds": []
            }),
        ];
        guard.dom_a11y_supplement = json!({
            "has_lang": false,
            "duplicate_ids": ["submit-btn"],
            "images_missing_alt": ["img[src=\"hero.png\"]"]
        });
    }
    let broken_audit = tool
        .execute(
            make_invocation(20, BROWSER_TOOL_ID, json!({ "action": "a11y_audit" }), caps),
            make_ctx(20),
        )
        .await
        .expect("degraded a11y audit");
    assert!(
        broken_audit.details_json["counts"]["violations"]
            .as_u64()
            .unwrap()
            >= 5
    );
    let audit_text = shown_text(&broken_audit);
    assert!(audit_text.contains("img[src=\"hero.png\"]"), "{audit_text}");

    tool.supervisor()
        .lock()
        .await
        .shutdown()
        .await
        .expect("shutdown");
    drop(fs::remove_dir_all(&browser_folder));
    drop(fs::remove_dir_all(&workspace));
}

#[tokio::test]
async fn browser_evaluate_tool_enforces_explicit_capability_grant_and_bounds_result_serialization()
{
    let server = RichMockServer::start().await;
    let supervisor = Arc::new(tokio::sync::Mutex::new(BrowserSupervisor::new(
        BrowserToolConfig::new(&server.ws_url).with_policy(
            BrowserSecurityPolicy::new()
                .with_allowed_origin("https://portal.example.com")
                .expect("origin"),
        ),
    )));
    let browser_tool = BrowserTool::from_supervisor(Arc::clone(&supervisor), &server.ws_url);
    let eval_tool = BrowserEvaluateTool::new(Arc::clone(&supervisor)).with_max_result_bytes(128);

    let nav_only = portal_caps();
    browser_tool
        .execute(
            make_invocation(
                1,
                BROWSER_TOOL_ID,
                json!({ "action": "open", "url": "https://portal.example.com/app" }),
                nav_only.clone(),
            ),
            make_ctx(1),
        )
        .await
        .expect("open tab");

    // 1. Denied without explicit browser-eval grant (even with nav caps or empty caps)
    for denied_caps in [Vec::new(), nav_only.clone()] {
        let err = eval_tool
            .execute(
                make_invocation(
                    2,
                    BROWSER_EVALUATE_TOOL_ID,
                    json!({ "expression": "document.title" }),
                    denied_caps,
                ),
                make_ctx(2),
            )
            .await
            .expect_err("browser_evaluate without explicit grant must fail closed");
        assert!(
            matches!(&err, SdkError::CapabilityDenied(msg) if msg.contains("EvalCapabilityDenied")),
            "got {err:?}"
        );
    }
    assert_eq!(
        server.state.lock().expect("lock").eval_expressions,
        [] as [String; 0]
    );

    // 2. Allowed with explicit browser-eval grant, with bounded result truncation!
    server.state.lock().expect("lock").eval_response_override = Some("x".repeat(4096));
    let eval_caps = vec![
        nav_cap("https://portal.example.com"),
        process_cap(BROWSER_EVAL_CAPABILITY_HANDLE),
    ];
    let ok = eval_tool
        .execute(
            make_invocation(
                3,
                BROWSER_EVALUATE_TOOL_ID,
                json!({ "expression": "window.__hugePayload()" }),
                eval_caps.clone(),
            ),
            make_ctx(3),
        )
        .await
        .expect("browser_evaluate with explicit grant must succeed");
    assert_eq!(ok.details_json["truncated"], true);
    assert!(ok.details_json["original_bytes"].as_u64().unwrap() >= 4096);
    assert!(ok.details_json["value"].as_str().unwrap().len() <= 128);

    // 3. Oversized expression fails closed before CDP!
    let huge_expr = "1+".repeat((MAX_EVAL_EXPRESSION_BYTES / 2) + 16);
    let oversized_err = eval_tool
        .execute(
            make_invocation(
                4,
                BROWSER_EVALUATE_TOOL_ID,
                json!({ "expression": huge_expr }),
                eval_caps,
            ),
            make_ctx(4),
        )
        .await
        .expect_err("oversized expression must be rejected");
    assert!(matches!(oversized_err, SdkError::InvalidArgument(_)));
}

#[tokio::test]
async fn cookies_and_storage_state_reject_include_values_and_enforce_policy_and_size_bounds() {
    let server = RichMockServer::start().await;
    let workspace = make_temp_dir("cookie-storage-hardening");
    let private_storage = make_temp_dir("cookie-storage-private");
    let tool = BrowserTool::new(
        BrowserToolConfig::new(&server.ws_url)
            .with_workspace_root(&workspace)
            .with_storage_state_dir(&private_storage)
            .with_policy(
                BrowserSecurityPolicy::new()
                    .with_allowed_origin("https://portal.example.com")
                    .expect("origin"),
            ),
    );
    let caps = portal_caps();

    tool.execute(
        make_invocation(
            1,
            BROWSER_TOOL_ID,
            json!({ "action": "open", "url": "https://portal.example.com/dashboard" }),
            caps.clone(),
        ),
        make_ctx(1),
    )
    .await
    .expect("open");

    // 1. Caller-supplied `include_values: true` is rejected on both cookies and storage_state.
    let cookie_leak_attempt = tool
        .execute(
            make_invocation(
                2,
                BROWSER_TOOL_ID,
                json!({ "action": "cookies", "operation": "get", "include_values": true }),
                caps.clone(),
            ),
            make_ctx(2),
        )
        .await
        .expect_err("include_values must be rejected on cookies");
    assert!(matches!(cookie_leak_attempt, SdkError::InvalidArgument(_)));

    let storage_leak_attempt = tool
        .execute(
            make_invocation(
                3,
                BROWSER_TOOL_ID,
                json!({ "action": "storage_state", "operation": "export", "include_values": true }),
                caps.clone(),
            ),
            make_ctx(3),
        )
        .await
        .expect_err("include_values must be rejected on storage_state");
    assert!(matches!(storage_leak_attempt, SdkError::InvalidArgument(_)));

    // 2. Cookie policy blocks url+wildcard domain, mismatched domain, and https + secure=false.
    for (call_id, cookie) in [
        (
            4,
            json!({
                "name": "hijack",
                "value": "v",
                "url": "https://portal.example.com/",
                "domain": ".example.com",
                "secure": true
            }),
        ),
        (
            5,
            json!({
                "name": "hijack",
                "value": "v",
                "url": "https://portal.example.com/",
                "domain": ".evil.example.net",
                "secure": true
            }),
        ),
        (
            6,
            json!({
                "name": "downgrade",
                "value": "v",
                "url": "https://portal.example.com/",
                "secure": false
            }),
        ),
    ] {
        let err = tool
            .execute(
                make_invocation(
                    call_id,
                    BROWSER_TOOL_ID,
                    json!({ "action": "cookies", "operation": "set", "cookies": [cookie] }),
                    caps.clone(),
                ),
                make_ctx(call_id),
            )
            .await
            .expect_err("cookie policy bypass must fail closed");
        assert!(matches!(err, SdkError::CapabilityDenied(_)), "got {err:?}");
    }

    // 3. Oversized inline storage_state value fails closed without leaking secret value.
    let mut portal_import_caps = caps.clone();
    portal_import_caps.push(storage_state_import_secret_cap(
        "https://portal.example.com",
    ));
    let oversized_value = format!("TOPSECRET-{}", "z".repeat(MAX_STORAGE_VALUE_BYTES));
    let oversized_inline = tool
        .execute(
            make_invocation(
                7,
                BROWSER_TOOL_ID,
                json!({
                    "action": "storage_state",
                    "operation": "import",
                    "storage_state": {
                        "cookies": [],
                        "origins": [{
                            "origin": "https://portal.example.com",
                            "local_storage": [{ "name": "k", "value": oversized_value }],
                            "session_storage": []
                        }]
                    }
                }),
                portal_import_caps.clone(),
            ),
            make_ctx(7),
        )
        .await
        .expect_err("oversized storage value must fail closed");
    assert!(matches!(oversized_inline, SdkError::InvalidArgument(_)));
    assert!(!oversized_inline.to_string().contains("TOPSECRET-"));

    // Oversized storage_state file in private storage_state_dir fails closed before JSON parse.
    let huge_file = private_storage.join("exports/huge-state.json");
    fs::create_dir_all(huge_file.parent().expect("parent")).expect("mkdir");
    fs::write(&huge_file, vec![b' '; MAX_STORAGE_STATE_FILE_BYTES + 16]).expect("write huge");
    let oversized_file_err = tool
        .execute(
            make_invocation(
                8,
                BROWSER_TOOL_ID,
                json!({
                    "action": "storage_state",
                    "operation": "import",
                    "path": "exports/huge-state.json"
                }),
                portal_import_caps,
            ),
            make_ctx(8),
        )
        .await
        .expect_err("oversized storage_state file must be rejected before JSON parse");
    assert!(matches!(oversized_file_err, SdkError::InvalidArgument(_)));
    assert!(
        oversized_file_err.to_string().contains("exceeds maximum"),
        "expected size bound error, got {oversized_file_err}"
    );

    drop(fs::remove_dir_all(&workspace));
    drop(fs::remove_dir_all(&private_storage));
}

#[tokio::test]
async fn hidden_rich_targets_fail_closed_and_wait_for_text_validates_rich_scopes() {
    let server = RichMockServer::start().await;
    let tool = BrowserTool::new(
        BrowserToolConfig::new(&server.ws_url).with_policy(
            BrowserSecurityPolicy::new()
                .with_allowed_origin("https://portal.example.com")
                .expect("origin"),
        ),
    );
    let caps = portal_caps();

    tool.execute(
        make_invocation(
            1,
            BROWSER_TOOL_ID,
            json!({ "action": "open", "url": "https://portal.example.com/form" }),
            caps.clone(),
        ),
        make_ctx(1),
    )
    .await
    .expect("open");

    // 1. Clicking, hovering, filling, or screenshotting an invisible (`visible: false`) element fails.
    for (call_id, args) in [
        (
            2,
            json!({ "action": "click", "selector": "#hidden-element" }),
        ),
        (
            3,
            json!({ "action": "hover", "selector": "#hidden-element" }),
        ),
        (
            4,
            json!({ "action": "fill", "selector": "#hidden-element", "value": "abc" }),
        ),
        (
            5,
            json!({ "action": "screenshot", "selector": "#hidden-element" }),
        ),
    ] {
        let err = tool
            .execute(
                make_invocation(call_id, BROWSER_TOOL_ID, args, caps.clone()),
                make_ctx(call_id),
            )
            .await
            .expect_err("invisible rich selector target must fail closed");
        assert!(matches!(err, SdkError::InvalidArgument(_)), "got {err:?}");
    }

    // 2. wait_for_text validates selector syntax and serializes rich iframe/role scopes cleanly.
    let bad_scope = tool
        .execute(
            make_invocation(
                6,
                BROWSER_TOOL_ID,
                json!({
                    "action": "wait_for_text",
                    "text": "Ready",
                    "selector": "iframe#box >> e1",
                    "timeout_ms": 200
                }),
                caps.clone(),
            ),
            make_ctx(6),
        )
        .await
        .expect_err("AriaRef inside iframe chain must be rejected by wait_for_text");
    assert!(matches!(bad_scope, SdkError::InvalidArgument(_)));

    tool.execute(
        make_invocation(
            7,
            BROWSER_TOOL_ID,
            json!({
                "action": "wait_for_text",
                "text": "Pay Now",
                "selector": "iframe#checkout >> role=button[name=\"Pay\"]",
                "timeout_ms": 500
            }),
            caps,
        ),
        make_ctx(7),
    )
    .await
    .expect("wait_for_text with rich iframe+role scope must succeed");

    let recorded = server
        .state
        .lock()
        .expect("lock")
        .last_text_query
        .clone()
        .expect("recorded text query");
    assert_eq!(recorded["scopeSelector"]["kind"], "iframe_chain");
    assert_eq!(
        recorded["scopeSelector"]["frames"][0]["css"],
        "iframe#checkout"
    );
    assert_eq!(recorded["scopeSelector"]["target"]["kind"], "role");
    assert_eq!(recorded["scopeSelector"]["target"]["role"], "button");
}

#[tokio::test]
async fn supervisor_respects_explicit_auto_launch_false_and_attempts_explicit_cdp_url_first() {
    // 1. Explicit auto_launch(false) with empty cdp_ws_url MUST NOT spawn a browser.
    let mut disabled = BrowserSupervisor::new(BrowserToolConfig::managed().with_auto_launch(false));
    let err = disabled
        .open_tab(Some("main"), None, None, None, &[])
        .await
        .expect_err("empty cdp_ws_url with auto_launch(false) must fail without spawning");
    assert!(matches!(
        err,
        oms_tool_browser::BrowserError::CdpTransport(_)
    ));
    assert!(disabled.managed_browser_ws_url().is_none());

    // 2. Explicit live cdp_ws_url + auto_launch(true) connects to explicit URL first without spawning.
    let server = RichMockServer::start().await;
    let mut prefer_explicit = BrowserSupervisor::new(
        BrowserToolConfig::new(&server.ws_url)
            .with_auto_launch(true)
            .with_policy(
                BrowserSecurityPolicy::new()
                    .with_allowed_origin("https://portal.example.com")
                    .expect("origin"),
            ),
    );
    let summary = prefer_explicit
        .open_tab(
            Some("main"),
            Some("https://portal.example.com/ok"),
            None,
            None,
            &[],
        )
        .await
        .expect("explicit live cdp_ws_url must be used before auto_launch");
    assert_eq!(summary.url, "https://portal.example.com/ok");
    assert!(prefer_explicit.managed_browser_ws_url().is_none());
    assert_eq!(prefer_explicit.config().cdp_ws_url, server.ws_url);
}

#[cfg(unix)]
#[tokio::test]
async fn supervisor_falls_back_to_managed_launch_when_explicit_cdp_url_is_unreachable_without_overwriting_config()
 {
    use std::os::unix::fs::PermissionsExt as _;

    let server = RichMockServer::start().await;
    let temp_root = make_temp_dir("fallback-launch");
    let fake_chrome = temp_root.join("fake-chromium.sh");
    fs::write(
        &fake_chrome,
        format!(
            "#!/bin/sh\n\
             printf 'DevTools listening on {ws}\\n' >&2\n\
             exec tail -f /dev/null\n",
            ws = server.ws_url,
        ),
    )
    .expect("write fake chrome");
    fs::set_permissions(&fake_chrome, fs::Permissions::from_mode(0o755)).expect("chmod");

    // Pick a closed ephemeral loopback port for the unreachable explicit URL.
    let dead_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let dead_port = dead_listener.local_addr().expect("addr").port();
    drop(dead_listener);
    let dead_ws = format!("ws://127.0.0.1:{dead_port}/devtools/browser/dead");

    let mut supervisor = BrowserSupervisor::new(
        BrowserToolConfig::new(&dead_ws)
            .with_auto_launch(true)
            .with_launch_config(
                ManagedBrowserLaunchConfig::default()
                    .with_executable_path(&fake_chrome)
                    .with_user_data_dir_root(&temp_root)
                    .with_startup_timeout_ms(5_000),
            )
            .with_policy(
                BrowserSecurityPolicy::new()
                    .with_allowed_origin("https://portal.example.com")
                    .expect("origin"),
            ),
    );

    let summary = supervisor
        .open_tab(
            Some("main"),
            Some("https://portal.example.com/fallback"),
            None,
            None,
            &[],
        )
        .await
        .expect("fallback managed launch must succeed when explicit URL is unreachable");
    assert_eq!(summary.url, "https://portal.example.com/fallback");
    assert_eq!(
        supervisor.managed_browser_ws_url(),
        Some(server.ws_url.as_str())
    );
    assert_eq!(
        supervisor.config().cdp_ws_url,
        dead_ws,
        "fallback launch must not overwrite configured explicit cdp_ws_url"
    );

    supervisor.shutdown().await.expect("shutdown");
    drop(fs::remove_dir_all(&temp_root));
}

#[tokio::test]
async fn storage_state_export_requires_high_severity_secret_grant_and_private_dir_outside_workspace()
 {
    let authority = classify_browser_action(BrowserActionKind::StorageState);
    assert_eq!(authority.approval_severity, ApprovalSeverity::High);

    let server = RichMockServer::start().await;
    let workspace = make_temp_dir("storage-secret-ws");
    let private_dir = make_temp_dir("storage-secret-priv");

    let no_priv_tool = BrowserTool::new(
        BrowserToolConfig::new(&server.ws_url)
            .with_workspace_root(&workspace)
            .with_policy(
                BrowserSecurityPolicy::new()
                    .with_allowed_origin("https://portal.example.com")
                    .expect("origin"),
            ),
    );
    let nav_only = portal_caps();
    no_priv_tool
        .execute(
            make_invocation(
                1,
                BROWSER_TOOL_ID,
                json!({ "action": "open", "url": "https://portal.example.com/account" }),
                nav_only.clone(),
            ),
            make_ctx(1),
        )
        .await
        .expect("open");

    let required = no_priv_tool
        .invocation_capabilities(&json!({
            "action": "storage_state",
            "operation": "export",
            "path": "session.json"
        }))
        .expect("invocation capabilities");
    assert!(
        required.contains(&storage_state_secret_cap("https://portal.example.com")),
        "expected origin-bound SecretUse in {required:?}"
    );

    let before_cmds = server.state.lock().expect("lock").commands.len();
    let denied = no_priv_tool
        .execute(
            make_invocation(
                2,
                BROWSER_TOOL_ID,
                json!({
                    "action": "storage_state",
                    "operation": "export",
                    "path": "session.json"
                }),
                nav_only.clone(),
            ),
            make_ctx(2),
        )
        .await
        .expect_err("export without SecretUse grant must fail closed");
    assert!(
        matches!(&denied, SdkError::CapabilityDenied(msg) if msg.contains("StorageStateCapabilityDenied")),
        "got {denied:?}"
    );
    assert_eq!(
        server.state.lock().expect("lock").commands.len(),
        before_cmds,
        "denied storage_state export must not touch CDP"
    );

    let mut portal_export_caps = nav_only.clone();
    portal_export_caps.push(storage_state_secret_cap("https://portal.example.com"));
    let missing_dir = no_priv_tool
        .execute(
            make_invocation(
                3,
                BROWSER_TOOL_ID,
                json!({
                    "action": "storage_state",
                    "operation": "export",
                    "path": "session.json"
                }),
                portal_export_caps.clone(),
            ),
            make_ctx(3),
        )
        .await
        .expect_err("export without dedicated private storage_state_dir must fail closed");
    assert!(matches!(missing_dir, SdkError::InvalidArgument(_)));
    assert!(!workspace.join("session.json").exists());

    let priv_tool = BrowserTool::new(
        BrowserToolConfig::new(&server.ws_url)
            .with_workspace_root(&workspace)
            .with_storage_state_dir(&private_dir)
            .with_policy(
                BrowserSecurityPolicy::new()
                    .with_allowed_origin("https://portal.example.com")
                    .expect("origin"),
            ),
    );
    priv_tool
        .execute(
            make_invocation(
                4,
                BROWSER_TOOL_ID,
                json!({ "action": "open", "url": "https://portal.example.com/account" }),
                nav_only.clone(),
            ),
            make_ctx(4),
        )
        .await
        .expect("open");
    let mut wrong_origin_caps = nav_only;
    wrong_origin_caps.push(storage_state_secret_cap("https://other.example.com"));
    let wrong_origin_err = priv_tool
        .execute(
            make_invocation(
                5,
                BROWSER_TOOL_ID,
                json!({
                    "action": "storage_state",
                    "operation": "export",
                    "path": "session.json"
                }),
                wrong_origin_caps,
            ),
            make_ctx(5),
        )
        .await
        .expect_err("SecretUse bound to a different origin must fail closed");
    assert!(matches!(wrong_origin_err, SdkError::CapabilityDenied(_)));
    assert!(!private_dir.join("session.json").exists());

    let nested_ws = workspace.join("nested-private");
    fs::create_dir_all(&nested_ws).expect("mkdir");
    let overlap_tool = BrowserTool::new(
        BrowserToolConfig::new(&server.ws_url)
            .with_workspace_root(&workspace)
            .with_storage_state_dir(&nested_ws)
            .with_policy(
                BrowserSecurityPolicy::new()
                    .with_allowed_origin("https://portal.example.com")
                    .expect("origin"),
            ),
    );
    overlap_tool
        .execute(
            make_invocation(
                6,
                BROWSER_TOOL_ID,
                json!({ "action": "open", "url": "https://portal.example.com/account" }),
                portal_export_caps.clone(),
            ),
            make_ctx(6),
        )
        .await
        .expect("open");
    let overlap_err = overlap_tool
        .execute(
            make_invocation(
                7,
                BROWSER_TOOL_ID,
                json!({
                    "action": "storage_state",
                    "operation": "export",
                    "path": "session.json"
                }),
                portal_export_caps,
            ),
            make_ctx(7),
        )
        .await
        .expect_err("storage_state_dir inside workspace_root must fail closed");
    assert!(matches!(overlap_err, SdkError::InvalidArgument(_)));
    assert!(!nested_ws.join("session.json").exists());

    drop(fs::remove_dir_all(&workspace));
    drop(fs::remove_dir_all(&private_dir));
}

#[tokio::test]
async fn storage_state_and_cookie_operations_use_live_frame_origin_and_host_only_cdp_cookies() {
    let server = RichMockServer::start().await;
    let tool = BrowserTool::new(
        BrowserToolConfig::new(&server.ws_url).with_policy(
            BrowserSecurityPolicy::new()
                .with_allowed_origin("https://origin-a.example.com")
                .expect("origin a")
                .with_allowed_origin("https://origin-b.example.com")
                .expect("origin b"),
        ),
    );
    let dual_caps = vec![
        nav_cap("https://origin-a.example.com"),
        nav_cap("https://origin-b.example.com"),
        process_cap(BROWSER_NAV_CAPABILITY_HANDLE),
    ];

    tool.execute(
        make_invocation(
            1,
            BROWSER_TOOL_ID,
            json!({ "action": "open", "url": "https://origin-a.example.com/start" }),
            dual_caps.clone(),
        ),
        make_ctx(1),
    )
    .await
    .expect("open origin A");

    server.state.lock().expect("lock").override_frame_url =
        Some("https://origin-b.example.com/profile".to_owned());
    server.state.lock().expect("lock").local_storage.clear();

    let mut dual_import_caps = dual_caps.clone();
    dual_import_caps.push(storage_state_import_secret_cap(
        "https://origin-a.example.com",
    ));
    dual_import_caps.push(storage_state_import_secret_cap(
        "https://origin-b.example.com",
    ));

    let imported = tool
        .execute(
            make_invocation(
                2,
                BROWSER_TOOL_ID,
                json!({
                    "action": "storage_state",
                    "operation": "import",
                    "storage_state": {
                        "cookies": [{
                            "name": "host_only_from_domain",
                            "value": "secret-a",
                            "domain": "origin-a.example.com",
                            "secure": true,
                            "http_only": true
                        }, {
                            "name": "fallback_cookie",
                            "value": "secret-b",
                            "secure": true,
                            "http_only": true
                        }],
                        "origins": [{
                            "origin": "https://origin-a.example.com",
                            "local_storage": [{ "name": "a_secret", "value": "top-secret-a" }],
                            "session_storage": []
                        }, {
                            "origin": "https://ORIGIN-B.EXAMPLE.COM:443/",
                            "local_storage": [{ "name": "b_token", "value": "ok-b" }],
                            "session_storage": []
                        }]
                    }
                }),
                dual_import_caps.clone(),
            ),
            make_ctx(2),
        )
        .await
        .expect("import storage_state with live origin refresh");
    assert_eq!(
        imported.details_json["loaded_origins"],
        json!(["https://ORIGIN-B.EXAMPLE.COM:443/"])
    );
    assert_eq!(
        imported.details_json["skipped_origins"],
        json!(["https://origin-a.example.com"])
    );

    {
        let guard = server.state.lock().expect("lock");
        assert_eq!(guard.last_set_cookies_wire.len(), 2);
        for wire in &guard.last_set_cookies_wire {
            assert!(
                wire.get("domain").is_none(),
                "CDP Network.setCookies must omit `domain` to create host-only cookies: {wire}"
            );
        }
        assert_eq!(
            guard.last_set_cookies_wire[0]["url"],
            "https://origin-a.example.com/"
        );
        assert_eq!(
            guard.last_set_cookies_wire[1]["url"],
            "https://origin-b.example.com/profile"
        );
        let write_payload = guard
            .last_write_storage_payload
            .as_ref()
            .expect("write storage payload");
        assert_eq!(
            write_payload["expected_origin"],
            "https://origin-b.example.com"
        );
        assert_eq!(
            guard.local_storage,
            vec![json!({ "name": "b_token", "value": "ok-b" })]
        );
    }

    server
        .state
        .lock()
        .expect("lock")
        .write_storage_origin_override = Some("https://origin-a.example.com".to_owned());
    let mismatch_err = tool
        .execute(
            make_invocation(
                3,
                BROWSER_TOOL_ID,
                json!({
                    "action": "storage_state",
                    "operation": "import",
                    "storage_state": {
                        "cookies": [],
                        "origins": [{
                            "origin": "https://origin-b.example.com",
                            "local_storage": [{ "name": "leak", "value": "must-not-write" }],
                            "session_storage": []
                        }]
                    }
                }),
                dual_import_caps,
            ),
            make_ctx(3),
        )
        .await
        .expect_err("mid-call origin change during isolated storage write must fail closed");
    assert!(
        matches!(mismatch_err, SdkError::CapabilityDenied(_)),
        "got {mismatch_err:?}"
    );
    server
        .state
        .lock()
        .expect("lock")
        .write_storage_origin_override = None;

    server.state.lock().expect("lock").override_frame_url =
        Some("https://origin-a.example.com/updated".to_owned());
    tool.execute(
        make_invocation(
            4,
            BROWSER_TOOL_ID,
            json!({
                "action": "cookies",
                "operation": "set",
                "cookies": [{
                    "name": "live_fallback",
                    "value": "v",
                    "secure": true
                }]
            }),
            dual_caps.clone(),
        ),
        make_ctx(4),
    )
    .await
    .expect("set_cookies with live fallback");
    assert_eq!(
        server.state.lock().expect("lock").last_set_cookies_wire[0]["url"],
        "https://origin-a.example.com/updated"
    );

    server.state.lock().expect("lock").override_frame_url =
        Some("https://origin-b.example.com/cleared".to_owned());
    tool.execute(
        make_invocation(
            5,
            BROWSER_TOOL_ID,
            json!({
                "action": "cookies",
                "operation": "clear",
                "cookie_names": ["live_fallback"]
            }),
            dual_caps,
        ),
        make_ctx(5),
    )
    .await
    .expect("clear_cookies with live url");
    assert_eq!(
        server
            .state
            .lock()
            .expect("lock")
            .last_delete_cookies_wire
            .last()
            .expect("delete cookie wire")["url"],
        "https://origin-b.example.com/cleared"
    );
}

#[tokio::test]
async fn clearing_all_cookies_leaves_those_of_other_sites() {
    let server = RichMockServer::start().await;
    let tool =
        BrowserTool::new(BrowserToolConfig::new(&server.ws_url).with_policy(portal_policy()));
    let other_site = json!({
        "name": "session_token",
        "value": "bank-session",
        "domain": "bank.example.net",
        "path": "/"
    });
    server
        .state
        .lock()
        .expect("lock")
        .cookies
        .push(other_site.clone());
    open_portal(&tool).await;

    let arguments = json!({ "action": "cookies", "operation": "clear" });
    let cleared = call(&tool, arguments, &portal_caps())
        .await
        .expect("clear cookies");

    assert_eq!(cleared.details_json["deleted"], 1);
    assert_eq!(server.state.lock().expect("lock").cookies, [other_site]);
}

#[tokio::test]
async fn open_dialogs_can_be_answered_and_the_page_is_checked_after_the_last_one() {
    let server = RichMockServer::start().await;
    let tool = BrowserTool::new(
        BrowserToolConfig::new(&server.ws_url)
            .with_command_timeout_ms(1_000)
            .with_policy(portal_policy()),
    );
    let caps = portal_caps();
    let opened = open_portal(&tool).await;
    server
        .state
        .lock()
        .expect("lock")
        .queued_events
        .push(json!({
            "method": "Page.javascriptDialogOpening",
            "sessionId": opened.details_json["session_id"],
            "params": { "type": "confirm", "message": "Delete it?" }
        }));
    call(&tool, json!({ "action": "console" }), &caps)
        .await
        .expect("flush the event");
    server.state.lock().expect("lock").open_dialogs = 2;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        let state = call(&tool, json!({ "action": "dialog" }), &caps)
            .await
            .expect("dialog state");
        if state.details_json["open"] == true {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the dialog was not reported"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let accept = json!({ "action": "dialog", "accept": true });
    let first = call(&tool, accept.clone(), &caps)
        .await
        .expect("answer the first dialog");
    assert!(
        shown_text(&first).contains("alert \"next one\""),
        "{}",
        shown_text(&first)
    );

    server.state.lock().expect("lock").override_frame_url =
        Some("https://evil.example.net/".to_owned());
    let left_the_site = call(&tool, accept, &caps).await;
    assert!(
        matches!(left_the_site, Err(SdkError::CapabilityDenied(_))),
        "{left_the_site:?}"
    );
    assert_eq!(server.state.lock().expect("lock").handled_dialogs.len(), 2);
}

#[tokio::test]
async fn requests_of_a_busy_page_do_not_hide_what_it_shows() {
    let server = RichMockServer::start().await;
    let tool =
        BrowserTool::new(BrowserToolConfig::new(&server.ws_url).with_policy(portal_policy()));
    let opened = open_portal(&tool).await;
    let session = &opened.details_json["session_id"];
    let requests = (0..2_000).map(|number| {
        json!({
            "method": "Network.requestWillBeSent",
            "sessionId": session,
            "params": {
                "requestId": format!("r{number}"),
                "request": { "url": "https://portal.example.com/poll" }
            }
        })
    });
    server
        .state
        .lock()
        .expect("lock")
        .queued_events
        .extend(requests);

    call(&tool, json!({ "action": "snapshot" }), &portal_caps())
        .await
        .expect("snapshot of a busy page");
}

#[tokio::test]
async fn rich_selector_interactions_enforce_occlusion_hit_test_and_scroll_checks_origin_on_miss() {
    let server = RichMockServer::start().await;
    let tool = BrowserTool::new(
        BrowserToolConfig::new(&server.ws_url).with_policy(
            BrowserSecurityPolicy::new()
                .with_allowed_origin("https://portal.example.com")
                .expect("origin"),
        ),
    );
    let caps = portal_caps();

    tool.execute(
        make_invocation(
            1,
            BROWSER_TOOL_ID,
            json!({ "action": "open", "url": "https://portal.example.com/checkout" }),
            caps.clone(),
        ),
        make_ctx(1),
    )
    .await
    .expect("open");

    server.state.lock().expect("lock").hit_test_blocker =
        Some("<div class=\"modal-overlay\">".to_owned());
    for (call_id, args) in [
        (
            2,
            json!({ "action": "click", "selector": "role=button[name=\"Pay\"]" }),
        ),
        (
            3,
            json!({ "action": "fill", "selector": "css=input#card", "value": "4111" }),
        ),
        (4, json!({ "action": "hover", "selector": "text=Pay" })),
        (
            5,
            json!({
                "action": "drag",
                "from_selector": "css=#drag-src",
                "to_x": 300.0,
                "to_y": 300.0
            }),
        ),
    ] {
        let err = tool
            .execute(
                make_invocation(call_id, BROWSER_TOOL_ID, args, caps.clone()),
                make_ctx(call_id),
            )
            .await
            .expect_err("occluded rich selector must fail closed");
        assert!(
            matches!(&err, SdkError::InvalidArgument(msg) if msg.contains("modal-overlay")),
            "expected occlusion blocker error, got {err:?}"
        );
    }
    assert!(
        server.state.lock().expect("lock").mouse_events.is_empty(),
        "no mouse events may be dispatched when rich-selector hit-test detects occlusion"
    );
    server.state.lock().expect("lock").hit_test_blocker = None;

    // Simulate mid-call navigation to an unauthorized origin during locate_rich_selector:
    // begin_page_access succeeds on portal.example.com, locate returns !found after navigation,
    // and scroll must still call check_page_origin and close the unauthorized tab!
    server
        .state
        .lock()
        .expect("lock")
        .switch_frame_url_on_locate = Some("https://evil.example.net/phish".to_owned());
    let scroll_err = tool
        .execute(
            make_invocation(
                6,
                BROWSER_TOOL_ID,
                json!({
                    "action": "scroll",
                    "selector": "#never-exists",
                    "delta_y": 200.0
                }),
                caps.clone(),
            ),
            make_ctx(6),
        )
        .await
        .expect_err(
            "scroll after mid-call unauthorized navigation must fail closed on origin check",
        );
    assert!(
        matches!(&scroll_err, SdkError::CapabilityDenied(msg) if msg.contains("RedirectOriginDenied")),
        "expected RedirectOriginDenied instead of InvalidArgument, got {scroll_err:?}"
    );
    let tabs = tool
        .execute(
            make_invocation(7, BROWSER_TOOL_ID, json!({ "action": "tabs" }), caps),
            make_ctx(7),
        )
        .await
        .expect("list tabs");
    assert_eq!(
        tabs.details_json["managed_tabs"].as_array().map(Vec::len),
        Some(0),
        "unauthorized tab must be closed when scroll detects mid-call origin drift"
    );
}

#[tokio::test]
async fn evaluate_bounds_large_thrown_js_exception_strings() {
    let server = RichMockServer::start().await;
    let supervisor = Arc::new(tokio::sync::Mutex::new(BrowserSupervisor::new(
        BrowserToolConfig::new(&server.ws_url).with_policy(
            BrowserSecurityPolicy::new()
                .with_allowed_origin("https://portal.example.com")
                .expect("origin"),
        ),
    )));
    let browser_tool = BrowserTool::from_supervisor(Arc::clone(&supervisor), &server.ws_url);
    let eval_tool = BrowserEvaluateTool::new(Arc::clone(&supervisor)).with_max_result_bytes(128);

    let eval_caps = vec![
        nav_cap("https://portal.example.com"),
        process_cap(BROWSER_EVAL_CAPABILITY_HANDLE),
    ];
    browser_tool
        .execute(
            make_invocation(
                1,
                BROWSER_TOOL_ID,
                json!({ "action": "open", "url": "https://portal.example.com/app" }),
                eval_caps.clone(),
            ),
            make_ctx(1),
        )
        .await
        .expect("open");

    server.state.lock().expect("lock").eval_exception_override = Some("E".repeat(2 * 1024 * 1024));
    let tool_err = eval_tool
        .execute(
            make_invocation(
                2,
                BROWSER_EVALUATE_TOOL_ID,
                json!({ "expression": "throw 'E'.repeat(2097152)" }),
                eval_caps.clone(),
            ),
            make_ctx(2),
        )
        .await
        .expect_err("thrown exception must return error");
    let tool_msg = tool_err.to_string();
    assert!(tool_msg.contains("exception truncated"));
    assert!(
        tool_msg.len() < 512,
        "BrowserEvaluateTool exception error must be bounded; len={}",
        tool_msg.len()
    );

    let sup_err = supervisor
        .lock()
        .await
        .evaluate_js(None, "throw 'E'.repeat(2097152)", &eval_caps)
        .await
        .expect_err("direct evaluate_js exception must return error");
    let sup_msg = sup_err.to_string();
    assert!(sup_msg.contains("exception truncated"));
    assert!(
        sup_msg.len() <= MAX_EVAL_RESULT_BYTES + 256,
        "direct evaluate_js exception error must respect MAX_EVAL_RESULT_BYTES; len={}",
        sup_msg.len()
    );
}

#[tokio::test]
async fn aria_ref_wait_queries_live_node_attachment_and_trace_stop_fails_fast_when_inactive() {
    let server = RichMockServer::start().await;
    let tool = BrowserTool::new(
        BrowserToolConfig::new(&server.ws_url).with_policy(
            BrowserSecurityPolicy::new()
                .with_allowed_origin("https://portal.example.com")
                .expect("origin"),
        ),
    );
    let caps = portal_caps();

    tool.execute(
        make_invocation(
            1,
            BROWSER_TOOL_ID,
            json!({ "action": "open", "url": "https://portal.example.com/live" }),
            caps.clone(),
        ),
        make_ctx(1),
    )
    .await
    .expect("open");

    let snap = tool
        .execute(
            make_invocation(
                2,
                BROWSER_TOOL_ID,
                json!({ "action": "snapshot" }),
                caps.clone(),
            ),
            make_ctx(2),
        )
        .await
        .expect("snapshot");
    let backend_id = snap.details_json["refs"]["e1"]["backend_node_id"]
        .as_i64()
        .expect("e1 backend_node_id");

    tool.execute(
        make_invocation(
            3,
            BROWSER_TOOL_ID,
            json!({
                "action": "wait_for_selector",
                "selector": "e1",
                "state": "attached",
                "timeout_ms": 200
            }),
            caps.clone(),
        ),
        make_ctx(3),
    )
    .await
    .expect("attached wait succeeds while node resolves and is connected");

    server
        .state
        .lock()
        .expect("lock")
        .detached_backend_node_ids
        .push(backend_id);
    tool.execute(
        make_invocation(
            4,
            BROWSER_TOOL_ID,
            json!({
                "action": "wait_for_selector",
                "selector": "e1",
                "state": "detached",
                "timeout_ms": 200
            }),
            caps.clone(),
        ),
        make_ctx(4),
    )
    .await
    .expect("detached wait must succeed when DOM.resolveNode reports node gone");

    let attached_timeout = tool
        .execute(
            make_invocation(
                5,
                BROWSER_TOOL_ID,
                json!({
                    "action": "wait_for_selector",
                    "selector": "e1",
                    "state": "attached",
                    "timeout_ms": 100
                }),
                caps.clone(),
            ),
            make_ctx(5),
        )
        .await
        .expect_err("attached wait must time out when node is detached");
    assert!(matches!(attached_timeout, SdkError::TimedOut(_)));

    {
        let mut guard = server.state.lock().expect("lock");
        guard.detached_backend_node_ids.clear();
        guard.disconnected_backend_node_ids.push(backend_id);
    }
    tool.execute(
        make_invocation(
            6,
            BROWSER_TOOL_ID,
            json!({
                "action": "wait_for_selector",
                "selector": "e1",
                "state": "detached",
                "timeout_ms": 200
            }),
            caps.clone(),
        ),
        make_ctx(6),
    )
    .await
    .expect("detached wait must succeed when node.isConnected is false");

    server.state.lock().expect("lock").commands.clear();
    let started = tokio::time::Instant::now();
    let inactive_err = tool
        .execute(
            make_invocation(7, BROWSER_TOOL_ID, json!({ "action": "trace_stop" }), caps),
            make_ctx(7),
        )
        .await
        .expect_err("trace_stop without active trace must fail");
    assert!(matches!(inactive_err, SdkError::InvalidArgument(_)));
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "inactive trace_stop must fail fast without waiting for trace timeout; elapsed={:?}",
        started.elapsed()
    );
    let sent_tracing_end = server
        .state
        .lock()
        .expect("lock")
        .commands
        .iter()
        .any(|(method, _)| method == "Tracing.end");
    assert!(
        !sent_tracing_end,
        "inactive trace_stop must not issue Tracing.end"
    );
}

#[tokio::test]
async fn storage_state_export_and_get_cookies_scope_to_main_origin_skip_opaque_and_reject_mid_export_origin_change()
 {
    let server = RichMockServer::start().await;
    let workspace = make_temp_dir("cookie-scope-ws");
    let private_dir = make_temp_dir("cookie-scope-priv");

    // Seed both main-frame cookies and embedded cross-origin subframe cookies.
    {
        let mut guard = server.state.lock().expect("lock");
        guard.cookies = vec![
            json!({
                "name": "portal_session",
                "value": "portal-raw-secret",
                "domain": "portal.example.com",
                "path": "/",
                "httpOnly": true,
                "secure": true,
                "sameSite": "Strict"
            }),
            json!({
                "name": "iframe_session",
                "value": "thirdparty-iframe-raw-secret",
                "domain": "iframe.thirdparty.example",
                "path": "/",
                "httpOnly": true,
                "secure": true,
                "sameSite": "None"
            }),
        ];
    }

    let tool = BrowserTool::new(
        BrowserToolConfig::new(&server.ws_url)
            .with_workspace_root(&workspace)
            .with_storage_state_dir(&private_dir)
            .with_policy(
                BrowserSecurityPolicy::new()
                    .with_allowed_origin("https://portal.example.com")
                    .expect("portal origin")
                    .with_allowed_origin("https://origin-a.example.com")
                    .expect("origin a")
                    .with_allowed_origin("https://origin-b.example.com")
                    .expect("origin b")
                    .with_subresource_rule(SubresourceRule::PublicOrigins),
            ),
    );

    let mut portal_export_caps = portal_caps();
    portal_export_caps.push(storage_state_secret_cap("https://portal.example.com"));

    tool.execute(
        make_invocation(
            1,
            BROWSER_TOOL_ID,
            json!({ "action": "open", "url": "https://portal.example.com/dashboard" }),
            portal_export_caps.clone(),
        ),
        make_ctx(1),
    )
    .await
    .expect("open portal tab");

    // 1. export_storage_state passes explicit main-frame URL to Network.getCookies and excludes
    // cross-origin subframe cookies even under SubresourceRule::PublicOrigins.
    let exported = tool
        .execute(
            make_invocation(
                2,
                BROWSER_TOOL_ID,
                json!({
                    "action": "storage_state",
                    "operation": "export",
                    "path": "portal-only.json"
                }),
                portal_export_caps.clone(),
            ),
            make_ctx(2),
        )
        .await
        .expect("export portal storage_state");
    assert_eq!(exported.details_json["cookie_count"], 1);
    {
        let guard = server.state.lock().expect("lock");
        assert_eq!(
            guard.get_cookies_params.last(),
            Some(&json!({ "urls": ["https://portal.example.com/dashboard"] })),
            "export_storage_state must scope Network.getCookies to the verified main-frame URL"
        );
    }
    let exported_disk =
        fs::read_to_string(private_dir.join("portal-only.json")).expect("read exported state");
    assert!(exported_disk.contains("portal_session"));
    assert!(exported_disk.contains("portal-raw-secret"));
    assert!(
        !exported_disk.contains("iframe_session")
            && !exported_disk.contains("thirdparty-iframe-raw-secret")
            && !exported_disk.contains("iframe.thirdparty.example"),
        "cross-origin subframe cookies must never leak into exported storage_state: {exported_disk}"
    );

    // 2. cookies get with omitted urls also scopes Network.getCookies to the main-frame URL.
    let cookies_out = tool
        .execute(
            make_invocation(
                3,
                BROWSER_TOOL_ID,
                json!({ "action": "cookies", "operation": "get" }),
                portal_caps(),
            ),
            make_ctx(3),
        )
        .await
        .expect("get cookies");
    assert_eq!(cookies_out.details_json["cookie_count"], 1);
    assert_eq!(
        cookies_out.details_json["cookies"][0]["name"],
        "portal_session"
    );
    assert_eq!(
        server.state.lock().expect("lock").get_cookies_params.last(),
        Some(&json!({ "urls": ["https://portal.example.com/dashboard"] }))
    );

    // 3. about:blank opaque origin returns empty cookies without calling Network.getCookies.
    let blank_caps = vec![
        process_cap(BROWSER_NAV_CAPABILITY_HANDLE),
        storage_state_secret_cap("about:blank"),
    ];
    tool.execute(
        make_invocation(
            4,
            BROWSER_TOOL_ID,
            json!({ "action": "open", "name": "blank" }),
            blank_caps.clone(),
        ),
        make_ctx(4),
    )
    .await
    .expect("open about:blank tab");
    server
        .state
        .lock()
        .expect("lock")
        .get_cookies_params
        .clear();
    let blank_export = tool
        .execute(
            make_invocation(
                5,
                BROWSER_TOOL_ID,
                json!({
                    "action": "storage_state",
                    "operation": "export",
                    "name": "blank",
                    "path": "blank.json"
                }),
                blank_caps.clone(),
            ),
            make_ctx(5),
        )
        .await
        .expect("export storage_state on about:blank");
    assert_eq!(blank_export.details_json["cookie_count"], 0);
    assert_eq!(blank_export.details_json["origin_count"], 0);
    assert!(
        server
            .state
            .lock()
            .expect("lock")
            .get_cookies_params
            .is_empty(),
        "about:blank export must not invoke Network.getCookies with omitted urls"
    );
    let blank_cookies = tool
        .execute(
            make_invocation(
                6,
                BROWSER_TOOL_ID,
                json!({ "action": "cookies", "operation": "get", "name": "blank" }),
                blank_caps,
            ),
            make_ctx(6),
        )
        .await
        .expect("get cookies on about:blank");
    assert_eq!(blank_cookies.details_json["cookie_count"], 0);
    assert!(
        server
            .state
            .lock()
            .expect("lock")
            .get_cookies_params
            .is_empty(),
        "about:blank get_cookies must not invoke Network.getCookies"
    );

    // 4. Mid-export origin change between two BOTH-granted origins fails closed instead of
    // pairing origin-a cookies with origin-b web storage.
    {
        let mut guard = server.state.lock().expect("lock");
        guard.cookies = vec![
            json!({
                "name": "origin_a_cookie",
                "value": "secret-a",
                "domain": "origin-a.example.com",
                "path": "/",
                "httpOnly": true,
                "secure": true
            }),
            json!({
                "name": "origin_b_cookie",
                "value": "secret-b",
                "domain": "origin-b.example.com",
                "path": "/",
                "httpOnly": true,
                "secure": true
            }),
        ];
    }
    let dual_export_caps = vec![
        nav_cap("https://origin-a.example.com"),
        nav_cap("https://origin-b.example.com"),
        process_cap(BROWSER_NAV_CAPABILITY_HANDLE),
        storage_state_secret_cap("https://origin-a.example.com"),
        storage_state_secret_cap("https://origin-b.example.com"),
    ];
    tool.execute(
        make_invocation(
            7,
            BROWSER_TOOL_ID,
            json!({
                "action": "open",
                "name": "dual",
                "url": "https://origin-a.example.com/start"
            }),
            dual_export_caps.clone(),
        ),
        make_ctx(7),
    )
    .await
    .expect("open origin-a tab");

    server
        .state
        .lock()
        .expect("lock")
        .switch_frame_url_on_get_cookies = Some("https://origin-b.example.com/account".to_owned());
    let drift_err = tool
        .execute(
            make_invocation(
                8,
                BROWSER_TOOL_ID,
                json!({
                    "action": "storage_state",
                    "operation": "export",
                    "name": "dual",
                    "path": "mixed-origins.json"
                }),
                dual_export_caps,
            ),
            make_ctx(8),
        )
        .await
        .expect_err("mid-export origin shift between two granted origins must fail closed");
    assert!(
        matches!(&drift_err, SdkError::CapabilityDenied(msg) if msg.contains("RedirectOriginDenied")),
        "expected RedirectOriginDenied on mid-export origin drift, got {drift_err:?}"
    );
    assert!(
        !private_dir.join("mixed-origins.json").exists(),
        "failed mid-export origin drift must not persist a mixed storage_state file"
    );

    drop(fs::remove_dir_all(&workspace));
    drop(fs::remove_dir_all(&private_dir));
}

#[tokio::test]
async fn storage_state_import_requires_secret_use_grant_before_reading_disk_or_cdp() {
    let server = RichMockServer::start().await;
    let workspace = make_temp_dir("import-secret-ws");
    let private_dir = make_temp_dir("import-secret-priv");
    let bundle_path = private_dir.join("admin.json");
    fs::write(
        &bundle_path,
        serde_json::to_vec_pretty(&json!({
            "cookies": [{
                "name": "admin_sid",
                "value": "raw-admin-cookie-secret",
                "url": "https://portal.example.com/",
                "secure": true,
                "http_only": true
            }],
            "origins": [{
                "origin": "https://portal.example.com",
                "local_storage": [{ "name": "token", "value": "raw-admin-ls-secret" }],
                "session_storage": []
            }]
        }))
        .expect("serialize bundle"),
    )
    .expect("write bundle");

    let tool = BrowserTool::new(
        BrowserToolConfig::new(&server.ws_url)
            .with_workspace_root(&workspace)
            .with_storage_state_dir(&private_dir)
            .with_policy(
                BrowserSecurityPolicy::new()
                    .with_allowed_origin("https://portal.example.com")
                    .expect("origin")
                    .with_allowed_origin("https://other.example.com")
                    .expect("other"),
            ),
    );
    let nav_only = portal_caps();
    tool.execute(
        make_invocation(
            1,
            BROWSER_TOOL_ID,
            json!({ "action": "open", "url": "https://portal.example.com/account" }),
            nav_only.clone(),
        ),
        make_ctx(1),
    )
    .await
    .expect("open");

    let required = tool
        .invocation_capabilities(&json!({
            "action": "storage_state",
            "operation": "import",
            "path": "admin.json"
        }))
        .expect("invocation capabilities");
    assert!(
        required.contains(&storage_state_import_secret_cap(
            "https://portal.example.com"
        )),
        "expected origin-bound import SecretUse in {required:?}"
    );

    let before_cmds = server.state.lock().expect("lock").commands.len();
    let denied_nav_only = tool
        .execute(
            make_invocation(
                2,
                BROWSER_TOOL_ID,
                json!({
                    "action": "storage_state",
                    "operation": "import",
                    "path": "admin.json"
                }),
                nav_only.clone(),
            ),
            make_ctx(2),
        )
        .await
        .expect_err("import without SecretUse must fail closed");
    assert!(
        matches!(&denied_nav_only, SdkError::CapabilityDenied(msg) if msg.contains("StorageStateCapabilityDenied")),
        "got {denied_nav_only:?}"
    );
    assert_eq!(
        server.state.lock().expect("lock").commands.len(),
        before_cmds,
        "denied storage_state import must fail before touching CDP"
    );

    // Pre-flight check must also fire before attempting to read a nonexistent private file path.
    let denied_missing_path = tool
        .execute(
            make_invocation(
                3,
                BROWSER_TOOL_ID,
                json!({
                    "action": "storage_state",
                    "operation": "import",
                    "path": "does-not-exist.json"
                }),
                nav_only.clone(),
            ),
            make_ctx(3),
        )
        .await
        .expect_err("unauthorized import must fail closed before file read");
    assert!(
        matches!(&denied_missing_path, SdkError::CapabilityDenied(msg) if msg.contains("StorageStateCapabilityDenied")),
        "got {denied_missing_path:?}"
    );

    // Holding only `storage_state_export` must NOT authorize `storage_state_import`.
    let mut export_only_caps = nav_only.clone();
    export_only_caps.push(storage_state_secret_cap("https://portal.example.com"));
    let denied_export_cap = tool
        .execute(
            make_invocation(
                4,
                BROWSER_TOOL_ID,
                json!({
                    "action": "storage_state",
                    "operation": "import",
                    "path": "admin.json"
                }),
                export_only_caps,
            ),
            make_ctx(4),
        )
        .await
        .expect_err("export SecretUse must not authorize import");
    assert!(
        matches!(&denied_export_cap, SdkError::CapabilityDenied(msg) if msg.contains("StorageStateCapabilityDenied")),
        "got {denied_export_cap:?}"
    );

    // Holding `storage_state_import` for a different origin must fail closed.
    let mut wrong_origin_caps = nav_only.clone();
    wrong_origin_caps.push(storage_state_import_secret_cap("https://other.example.com"));
    let denied_wrong_origin = tool
        .execute(
            make_invocation(
                5,
                BROWSER_TOOL_ID,
                json!({
                    "action": "storage_state",
                    "operation": "import",
                    "path": "admin.json"
                }),
                wrong_origin_caps,
            ),
            make_ctx(5),
        )
        .await
        .expect_err("wrong-origin import SecretUse must fail closed");
    assert!(
        matches!(&denied_wrong_origin, SdkError::CapabilityDenied(msg) if msg.contains("StorageStateCapabilityDenied")),
        "got {denied_wrong_origin:?}"
    );

    // Matching origin-bound `storage_state_import` SecretUse succeeds.
    let mut import_caps = nav_only;
    import_caps.push(storage_state_import_secret_cap(
        "https://portal.example.com",
    ));
    let ok = tool
        .execute(
            make_invocation(
                6,
                BROWSER_TOOL_ID,
                json!({
                    "action": "storage_state",
                    "operation": "import",
                    "path": "admin.json"
                }),
                import_caps,
            ),
            make_ctx(6),
        )
        .await
        .expect("origin-bound storage_state import with SecretUse must succeed");
    assert_eq!(ok.details_json["cookies_imported"], 1);

    drop(fs::remove_dir_all(&workspace));
    drop(fs::remove_dir_all(&private_dir));
}

#[tokio::test]
async fn downloads_are_confined_in_a_started_browser_and_untouched_in_that_of_the_user() {
    let server = RichMockServer::start().await;
    let folder = make_temp_dir("downloads");
    let download_dir = folder.join("data").join("browser-downloads");

    // 1. A started browser saves only in `download_dir`, which is created, and knows that before
    //    any navigation or click can trigger a download.
    let confined_tool = BrowserTool::new(
        started_browser_config(&server, &folder)
            .with_mode(BrowserMode::Visible)
            .with_download_dir(&download_dir)
            .with_policy(portal_policy()),
    );
    open_portal(&confined_tool).await;
    {
        let guard = server.state.lock().expect("lock");
        let position = |name: &str| {
            guard
                .commands
                .iter()
                .position(|(method, _)| method == name)
                .unwrap_or_else(|| panic!("`{name}` was not sent"))
        };
        let restricted = position("Browser.setDownloadBehavior");
        assert!(restricted < position("Page.navigate"));
        let (_, params) = &guard.commands[restricted];
        let canonical = canonicalize_confinement_root(&download_dir).expect("created folder");
        assert_eq!(params["behavior"], "allow");
        assert_eq!(params["eventsEnabled"], true);
        assert_eq!(params["downloadPath"], canonical.display().to_string());
    }

    // 2. Without a folder it refuses downloads.
    server.state.lock().expect("lock").commands.clear();
    let denied_tool =
        BrowserTool::new(started_browser_config(&server, &folder).with_policy(portal_policy()));
    open_portal(&denied_tool).await;
    {
        let guard = server.state.lock().expect("lock");
        let (_, params) = guard
            .commands
            .iter()
            .find(|(method, _)| method == "Browser.setDownloadBehavior")
            .expect("downloads must be refused");
        assert_eq!(params["behavior"], "deny");
        assert!(params.get("downloadPath").is_none());
    }

    // 3. The setting would also apply to the user's own tabs in a browser that already ran.
    server.state.lock().expect("lock").commands.clear();
    let attached_tool = BrowserTool::new(
        BrowserToolConfig::new(&server.ws_url)
            .with_download_dir(&download_dir)
            .with_policy(portal_policy()),
    );
    open_portal(&attached_tool).await;
    let set_dir = json!({ "action": "downloads", "operation": "set_dir", "path": "mine" });
    let refused = call(&attached_tool, set_dir, &portal_caps()).await;
    assert!(
        matches!(refused, Err(SdkError::InvalidArgument(_))),
        "{refused:?}"
    );
    assert!(
        !server
            .state
            .lock()
            .expect("lock")
            .commands
            .iter()
            .any(|(method, _)| method.ends_with("setDownloadBehavior"))
    );

    for tool in [confined_tool, denied_tool] {
        let mut supervisor = tool.supervisor().lock().await;
        supervisor.shutdown().await.expect("shutdown");
    }
    drop(fs::remove_dir_all(&folder));
}

#[tokio::test]
async fn har_downloads_dialogs_and_console_redact_fragments_userinfo_and_presigned_query_tokens() {
    let server = RichMockServer::start().await;
    let workspace = make_temp_dir("redact-telemetry-ws");
    let dl_dir = make_temp_dir("redact-telemetry-dl");
    let tool = BrowserTool::new(
        BrowserToolConfig::new(&server.ws_url)
            .with_workspace_root(&workspace)
            .with_download_dir(&dl_dir)
            .with_policy(
                BrowserSecurityPolicy::new()
                    .with_allowed_origin("https://portal.example.com")
                    .expect("origin"),
            ),
    );
    let mut caps = portal_caps();
    caps.push(workspace_write_cap(None));

    tool.execute(
        make_invocation(
            1,
            BROWSER_TOOL_ID,
            json!({
                "action": "open",
                "url": "https://portal.example.com/callback#access_token=FRAG_OAUTH_SECRET&state=ok"
            }),
            caps.clone(),
        ),
        make_ctx(1),
    )
    .await
    .expect("open fragment callback");

    {
        let mut guard = server.state.lock().expect("lock");
        guard.queued_events.push(json!({
            "method": "Browser.downloadWillBegin",
            "params": {
                "guid": "dl-secret-1",
                "url": "https://ghp_user_secret@files.example.com/archive.zip?sig=PRESIGNED_SIG_SECRET&X-Amz-Security-Token=AWS_STS_SECRET",
                "suggestedFilename": "archive.zip"
            }
        }));
        guard.queued_events.push(json!({
            "method": "Page.javascriptDialogOpening",
            "sessionId": "sess-target-1",
            "params": {
                "type": "alert",
                "message": "Check token",
                "url": "https://portal.example.com/callback#id_token=DIALOG_JWT_SECRET"
            }
        }));
        guard.queued_events.push(json!({
            "method": "Runtime.exceptionThrown",
            "sessionId": "sess-target-1",
            "params": {
                "exceptionDetails": {
                    "text": "Unhandled rejection",
                    "url": "https://portal.example.com/app.js?api_key=CONSOLE_API_KEY#access_token=CONSOLE_FRAG_SECRET",
                    "lineNumber": 7,
                    "columnNumber": 3
                }
            }
        }));
    }

    // Trigger a CDP round-trip so the mock flushes queued events.
    let har_out = tool
        .execute(
            make_invocation(
                2,
                BROWSER_TOOL_ID,
                json!({ "action": "har", "save_path": "out.har" }),
                caps.clone(),
            ),
            make_ctx(2),
        )
        .await
        .expect("export har");
    let har_disk = fs::read_to_string(workspace.join("out.har")).expect("read out.har");
    assert!(
        !har_disk.contains("FRAG_OAUTH_SECRET"),
        "HAR file leaked URL fragment token: {har_disk}"
    );
    assert!(
        !har_out
            .details_json
            .to_string()
            .contains("FRAG_OAUTH_SECRET"),
        "HAR tool output leaked URL fragment token"
    );

    tokio::time::sleep(Duration::from_millis(25)).await;

    let downloads_out = tool
        .execute(
            make_invocation(
                3,
                BROWSER_TOOL_ID,
                json!({ "action": "downloads", "operation": "list" }),
                caps.clone(),
            ),
            make_ctx(3),
        )
        .await
        .expect("list downloads");
    let downloads_json = downloads_out.details_json.to_string();
    for leaked in ["ghp_user_secret", "PRESIGNED_SIG_SECRET", "AWS_STS_SECRET"] {
        assert!(
            !downloads_json.contains(leaked),
            "downloads list leaked `{leaked}`: {downloads_json}"
        );
    }

    let dialog_out = tool
        .execute(
            make_invocation(
                4,
                BROWSER_TOOL_ID,
                json!({ "action": "dialog", "operation": "status" }),
                caps.clone(),
            ),
            make_ctx(4),
        )
        .await
        .expect("dialog status");
    assert!(
        !dialog_out
            .details_json
            .to_string()
            .contains("DIALOG_JWT_SECRET"),
        "dialog state leaked fragment token: {}",
        dialog_out.details_json
    );

    let console_out = tool
        .execute(
            make_invocation(5, BROWSER_TOOL_ID, json!({ "action": "console" }), caps),
            make_ctx(5),
        )
        .await
        .expect("console messages");
    let console_json = console_out.details_json.to_string();
    for leaked in ["CONSOLE_API_KEY", "CONSOLE_FRAG_SECRET"] {
        assert!(
            !console_json.contains(leaked),
            "console output leaked `{leaked}`: {console_json}"
        );
    }

    drop(fs::remove_dir_all(&workspace));
    drop(fs::remove_dir_all(&dl_dir));
}
