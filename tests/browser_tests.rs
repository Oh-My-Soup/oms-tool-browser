//! Integration & security tests for `oms-tool-browser`
//! (RFC-0001 v5 §4.2, §4.3, §4.4 Slot 3, §6.2, B5).

#![forbid(unsafe_code)]

use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

use base64::Engine as _;
use futures_util::{SinkExt, StreamExt};
use oms_confinement::{ConfinementPolicy, probe_confinement_support, spawn_confined};
use oms_contracts::{
    ApprovalSeverity, BranchId, CapabilitySpec, ConnectionEpoch, ContentBlock, ContractSlot,
    LogicalCallId, ModuleManifest, ModuleTransport, NetworkProtocol, RedirectPolicy,
    ResourceHandleId, SchedulingClass, SessionId, ToolInvocation, TrustClass, TurnId,
};
use oms_sdk::{
    CancelSignal, DenyAllHostCapProxy, ProgressReporter, RpcToolClient, SdkError, Tool,
    ToolExecutionContext, default_handshake_info,
};
use oms_tool_browser::{
    AriaElementBox, AriaSnapshotOptions, BROWSER_EVAL_CAPABILITY_HANDLE, BROWSER_EVALUATE_TOOL_ID,
    BROWSER_NAV_CAPABILITY_HANDLE, BROWSER_TOOL_ID, BrowserActionKind, BrowserError,
    BrowserSecurityPolicy, BrowserSupervisor, BrowserTool, BrowserToolConfig,
    COORDINATE_SAFE_VIEWPORT_HEIGHT, COORDINATE_SAFE_VIEWPORT_WIDTH, CdpClient, MODULE_ID,
    RawCdpAxNode, RawCdpAxValue, classify_browser_action, compile_aria_snapshot,
    module_manifest_toml, parse_aria_ref_selector,
};
use oms_wire::{WireDeadlines, WireLimits};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message;

fn make_ctx(call_id: u64) -> ToolExecutionContext {
    ToolExecutionContext {
        host_caps: Arc::new(DenyAllHostCapProxy::new("unused in browser test")),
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

fn nav_cap(
    origin: &str,
    protocol: NetworkProtocol,
    redirect_policy: RedirectPolicy,
) -> CapabilitySpec {
    CapabilitySpec::NetworkConnect {
        origin: origin.to_owned(),
        protocol,
        redirect_policy,
    }
}

fn process_cap(handle: &str) -> CapabilitySpec {
    CapabilitySpec::ProcessSpawn {
        allowed_program_handles: vec![ResourceHandleId::new(handle).expect("valid handle")],
        allow_network: true,
    }
}

// ============================================================================
// Mock Tokio `tokio-tungstenite` CDP Server
// ============================================================================

#[derive(Debug, Default)]
struct MockCdpState {
    commands: Vec<(String, Value)>,
    open_targets: Vec<(String, String)>,
    closed_targets: Vec<String>,
    mouse_events: Vec<Value>,
    key_events: Vec<Value>,
    eval_expressions: Vec<String>,
    /// Optional redirect sequence emitted after `Page.navigate`: list of `Page.frameNavigated` URLs.
    redirect_chain_for_url: Vec<(String, Vec<String>)>,
    /// Pages the main frame moves through while `Accessibility.getFullAXTree` is running.
    navigate_during_snapshot: Vec<String>,
    /// Page the main frame moves to when the left mouse button is pressed.
    navigate_on_click: Option<String>,
    /// Answer `Target.closeTarget` with `success: false` and keep the target open.
    refuse_close: bool,
    /// Methods that get no answer.
    unanswered: Vec<&'static str>,
    /// The connection ends after the answer to this method.
    hang_up_after: Option<&'static str>,
    /// Elements have no box, as if the page did not show them.
    without_boxes: bool,
    /// The pieces of every element, in place of the usual ones.
    content_quads: Option<Vec<[f64; 8]>>,
    /// The area (left, top, right, bottom) in which a click reaches the element it is meant for, and
    /// the tag that is around it. Without it every click does.
    reachable: Option<([f64; 4], &'static str)>,
    /// The accessibility tree, in place of the usual one.
    ax_nodes: Option<Vec<Value>>,
    /// Accept new TCP connections, but never answer the WebSocket handshake.
    ignore_new_connections: bool,
}

/// CDP `Page.Frame` for a page. A URL written as `error:<url>` is a page that failed to load.
fn mock_frame(url: &str) -> Value {
    match url.strip_prefix("error:") {
        Some(failed_url) => json!({
            "id": "frame-main",
            "url": "chrome-error://chromewebdata/",
            "unreachableUrl": failed_url,
        }),
        None => json!({ "id": "frame-main", "url": url }),
    }
}

impl MockCdpState {
    /// Change the page a target shows without any CDP command, as a script in the page can.
    fn show_page(&mut self, target_id: &str, new_url: &str) {
        for (tid, url) in &mut self.open_targets {
            if tid.as_str() == target_id {
                new_url.clone_into(url);
            }
        }
    }

    fn command_count(&self, method: &str) -> usize {
        self.commands
            .iter()
            .filter(|(name, _)| name == method)
            .count()
    }
}

fn frame_navigated_event(url: &str, session_id: Option<&str>) -> Value {
    let mut event = json!({
        "method": "Page.frameNavigated",
        "params": { "frame": mock_frame(url) }
    });
    if let Some(sid) = session_id {
        event["sessionId"] = json!(sid);
    }
    event
}

struct MockCdpServer {
    ws_url: String,
    state: Arc<Mutex<MockCdpState>>,
    task: tokio::task::JoinHandle<()>,
}

impl MockCdpServer {
    async fn start() -> Self {
        Self::start_with_redirects(Vec::new()).await
    }

    async fn start_with_redirects(redirect_chain_for_url: Vec<(String, Vec<String>)>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback mock CDP listener");
        let addr = listener.local_addr().expect("local_addr");
        let ws_url = format!("ws://127.0.0.1:{}/devtools/browser/mock", addr.port());

        let state = Arc::new(Mutex::new(MockCdpState {
            redirect_chain_for_url,
            ..MockCdpState::default()
        }));
        let state_bg = Arc::clone(&state);

        let task = tokio::spawn(async move {
            let mut target_seq = 1u64;
            while let Ok((tcp_stream, _)) = listener.accept().await {
                let st = Arc::clone(&state_bg);
                let my_seq_start = target_seq;
                target_seq += 100;
                tokio::spawn(async move {
                    let ignored = st.lock().expect("mock state lock").ignore_new_connections;
                    if ignored {
                        // Keeps `tcp_stream` open until the test ends.
                        std::future::pending::<()>().await;
                    }
                    let Ok(ws) = tokio_tungstenite::accept_async(tcp_stream).await else {
                        return;
                    };
                    let (mut sink, mut stream) = ws.split();
                    let mut local_seq = my_seq_start;

                    while let Some(Ok(msg)) = stream.next().await {
                        let txt = match msg {
                            Message::Text(text) => text.to_string(),
                            Message::Binary(bytes) => {
                                String::from_utf8(bytes.to_vec()).unwrap_or_default()
                            }
                            Message::Close(_) => break,
                            _ => continue,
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

                        // Session ids are `sess-<target id>`.
                        let session_target = session_id
                            .as_deref()
                            .and_then(|sid| sid.strip_prefix("sess-"))
                            .unwrap_or("")
                            .to_owned();

                        let mut pre_events: Vec<Value> = Vec::new();
                        let mut post_events: Vec<Value> = Vec::new();
                        let result = {
                            let mut guard = st.lock().expect("mock state lock");
                            guard.commands.push((method.clone(), params.clone()));

                            match method.as_str() {
                                "Target.createTarget" => {
                                    let tid = format!("target-{local_seq}");
                                    local_seq += 1;
                                    let url = params
                                        .get("url")
                                        .and_then(Value::as_str)
                                        .unwrap_or("about:blank")
                                        .to_owned();
                                    guard.open_targets.push((tid.clone(), url));
                                    json!({ "targetId": tid })
                                }
                                "Target.attachToTarget" => {
                                    let tid = params
                                        .get("targetId")
                                        .and_then(Value::as_str)
                                        .unwrap_or("target-1");
                                    json!({ "sessionId": format!("sess-{tid}") })
                                }
                                "Target.getTargets" => {
                                    let infos: Vec<Value> = guard
                                        .open_targets
                                        .iter()
                                        .map(|(tid, url)| {
                                            json!({
                                                "targetId": tid,
                                                "type": "page",
                                                "title": "Mock Page",
                                                "url": url,
                                                "attached": true,
                                            })
                                        })
                                        .collect();
                                    json!({ "targetInfos": infos })
                                }
                                "Target.closeTarget" => {
                                    let tid = params
                                        .get("targetId")
                                        .and_then(Value::as_str)
                                        .unwrap_or("")
                                        .to_owned();
                                    if guard.refuse_close {
                                        json!({ "success": false })
                                    } else {
                                        guard.open_targets.retain(|(id, _)| id != &tid);
                                        guard.closed_targets.push(tid);
                                        json!({ "success": true })
                                    }
                                }
                                "Page.getFrameTree" => {
                                    let frame = guard
                                        .open_targets
                                        .iter()
                                        .find(|(tid, _)| tid == &session_target)
                                        .map(|(_, url)| mock_frame(url));
                                    json!({ "frameTree": { "frame": frame } })
                                }
                                "Page.navigate" => {
                                    let url = params
                                        .get("url")
                                        .and_then(Value::as_str)
                                        .unwrap_or("")
                                        .to_owned();
                                    let hops = guard
                                        .redirect_chain_for_url
                                        .iter()
                                        .find(|(trigger, _)| trigger == &url)
                                        .map_or_else(
                                            || vec![url.clone()],
                                            |(_, chain)| chain.clone(),
                                        );

                                    for hop_url in hops {
                                        guard.show_page(&session_target, &hop_url);
                                        post_events.push(frame_navigated_event(
                                            &hop_url,
                                            session_id.as_deref(),
                                        ));
                                    }
                                    let mut load_ev = json!({
                                        "method": "Page.loadEventFired",
                                        "params": { "timestamp": 1.0 }
                                    });
                                    if let Some(sid) = &session_id {
                                        load_ev["sessionId"] = Value::String(sid.clone());
                                    }
                                    post_events.push(load_ev);
                                    json!({ "frameId": "frame-main" })
                                }
                                "Accessibility.getFullAXTree" if guard.ax_nodes.is_some() => {
                                    json!({ "nodes": guard.ax_nodes })
                                }
                                "Accessibility.getFullAXTree" => {
                                    for url in std::mem::take(&mut guard.navigate_during_snapshot) {
                                        guard.show_page(&session_target, &url);
                                        pre_events.push(frame_navigated_event(
                                            &url,
                                            session_id.as_deref(),
                                        ));
                                    }
                                    json!({
                                        "nodes": [
                                            {
                                                "nodeId": "1",
                                                "ignored": false,
                                                "role": { "type": "role", "value": "RootWebArea" },
                                                "name": { "type": "computedString", "value": "OMS Portal" },
                                                "childIds": ["2", "3"]
                                            },
                                            {
                                                "nodeId": "2",
                                                "parentId": "1",
                                                "ignored": false,
                                                "role": { "type": "role", "value": "heading" },
                                                "name": { "type": "computedString", "value": "Welcome Back" },
                                                "properties": [
                                                    { "name": "level", "value": { "type": "integer", "value": 1 } }
                                                ],
                                                "childIds": []
                                            },
                                            {
                                                "nodeId": "3",
                                                "parentId": "1",
                                                "ignored": true,
                                                "role": { "type": "role", "value": "GenericContainer" },
                                                "childIds": ["4", "5"]
                                            },
                                            {
                                                "nodeId": "4",
                                                "parentId": "3",
                                                "ignored": false,
                                                "role": { "type": "role", "value": "button" },
                                                "name": { "type": "computedString", "value": "Sign In" },
                                                "backendDOMNodeId": 101,
                                                "childIds": []
                                            },
                                            {
                                                "nodeId": "5",
                                                "parentId": "3",
                                                "ignored": false,
                                                "role": { "type": "role", "value": "textbox" },
                                                "name": { "type": "computedString", "value": "Email Address" },
                                                "value": { "type": "string", "value": "" },
                                                "backendDOMNodeId": 102,
                                                "properties": [
                                                    { "name": "focused", "value": { "type": "boolean", "value": true } }
                                                ],
                                                "childIds": []
                                            }
                                        ]
                                    })
                                }
                                "DOM.resolveNode" => {
                                    let bid = params
                                        .get("backendNodeId")
                                        .and_then(Value::as_i64)
                                        .unwrap_or(0);
                                    json!({
                                        "object": {
                                            "type": "object",
                                            "subtype": "node",
                                            "className": "HTMLElement",
                                            "objectId": format!("obj-{bid}")
                                        }
                                    })
                                }
                                "Page.createIsolatedWorld" => json!({ "executionContextId": 7 }),
                                "Runtime.callFunctionOn" => {
                                    let points: Vec<[f64; 2]> = serde_json::from_value(
                                        params["arguments"][0]["value"].clone(),
                                    )
                                    .expect("points");
                                    let ([left, top, right, bottom], tag) = guard
                                        .reachable
                                        .unwrap_or(([0.0, 0.0, f64::MAX, f64::MAX], ""));
                                    let reached = points.iter().position(|[x, y]| {
                                        (left..right).contains(x) && (top..bottom).contains(y)
                                    });
                                    let value =
                                        reached.map_or_else(|| json!(tag), |index| json!(index));
                                    json!({ "result": { "value": value } })
                                }
                                "DOM.getContentQuads" if guard.without_boxes => json!({}),
                                "DOM.getContentQuads" if guard.content_quads.is_some() => {
                                    json!({ "quads": guard.content_quads })
                                }
                                "DOM.getContentQuads" => {
                                    let bid = params
                                        .get("backendNodeId")
                                        .and_then(Value::as_i64)
                                        .unwrap_or(0);
                                    if bid == 101 {
                                        // Button at (200, 300) size 100x40 -> center (250, 320)
                                        json!({
                                            "quads": [
                                                [200.0, 300.0, 300.0, 300.0, 300.0, 340.0, 200.0, 340.0]
                                            ]
                                        })
                                    } else {
                                        // Textbox at (200, 220) size 240x36 -> center (320, 238)
                                        json!({
                                            "quads": [
                                                [200.0, 220.0, 440.0, 220.0, 440.0, 256.0, 200.0, 256.0]
                                            ]
                                        })
                                    }
                                }
                                "Input.dispatchMouseEvent" => {
                                    if params["type"] == "mousePressed" {
                                        if let Some(url) = guard.navigate_on_click.take() {
                                            guard.show_page(&session_target, &url);
                                        }
                                    }
                                    guard.mouse_events.push(params);
                                    json!({})
                                }
                                "Input.dispatchKeyEvent" => {
                                    guard.key_events.push(params);
                                    json!({})
                                }
                                "Runtime.evaluate" => {
                                    let expr = params
                                        .get("expression")
                                        .and_then(Value::as_str)
                                        .unwrap_or("")
                                        .to_owned();
                                    guard.eval_expressions.push(expr.clone());
                                    json!({
                                        "result": {
                                            "type": "string",
                                            "value": format!("eval-ok:{expr}")
                                        }
                                    })
                                }
                                "Page.captureScreenshot" => {
                                    // Deterministic PNG header bytes encoded as base64
                                    let fake_png =
                                        b"\x89PNG\r\n\x1a\nmock-coordinate-safe-1280x896-frame";
                                    let b64 =
                                        base64::engine::general_purpose::STANDARD.encode(fake_png);
                                    json!({ "data": b64 })
                                }
                                _ => json!({}),
                            }
                        };

                        let (is_unanswered, is_last) = {
                            let guard = st.lock().expect("mock state lock");
                            (
                                guard.unanswered.contains(&method.as_str()),
                                guard.hang_up_after == Some(method.as_str()),
                            )
                        };
                        if is_unanswered {
                            continue;
                        }
                        for ev in pre_events {
                            if sink
                                .send(Message::Text(ev.to_string().into()))
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                        let mut resp = json!({
                            "id": id,
                            "result": result,
                        });
                        if let Some(sid) = &session_id {
                            resp["sessionId"] = Value::String(sid.clone());
                        }
                        if sink
                            .send(Message::Text(resp.to_string().into()))
                            .await
                            .is_err()
                            || is_last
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

    /// Stop listening, so that new connections are refused. Open connections stay.
    async fn stop_listening(&mut self) {
        self.task.abort();
        let stopped = (&mut self.task).await;
        assert!(stopped.is_err(), "the accept loop only ends by abort");
    }
}

impl Drop for MockCdpServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

// ============================================================================
// Tests
// ============================================================================

#[test]
fn manifest_validates_against_oms_contracts_schema() {
    let manifest =
        ModuleManifest::from_toml_str(module_manifest_toml()).expect("oms-module.toml must parse");
    assert_eq!(manifest.module_id.as_str(), MODULE_ID);
    assert_eq!(manifest.transport, ModuleTransport::NativeRpcStdio);
    assert_eq!(manifest.trust_class, TrustClass::ConfinedNative);
    assert_eq!(manifest.interfaces.len(), 1);
    assert_eq!(manifest.interfaces[0].slot, ContractSlot::Tool);
}

#[tokio::test]
async fn full_cdp_lifecycle_open_navigate_snapshot_click_fill_press_screenshot_mode_close() {
    let server = MockCdpServer::start().await;
    let policy = BrowserSecurityPolicy::new()
        .with_allowed_origin("https://portal.example.com")
        .expect("valid origin");
    let config = BrowserToolConfig::new(&server.ws_url).with_policy(policy);
    let tool = BrowserTool::new(config);

    let caps = vec![
        nav_cap(
            "https://portal.example.com",
            NetworkProtocol::Https,
            RedirectPolicy::SameOriginOnly,
        ),
        process_cap(BROWSER_NAV_CAPABILITY_HANDLE),
    ];

    // 1. Open tab (oversized viewport 2560x1600 must clamp to coordinate-safe <= 1280x896!)
    let open_out = tool
        .execute(
            make_invocation(
                1,
                BROWSER_TOOL_ID,
                json!({
                    "action": "open",
                    "name": "main",
                    "viewport": { "width": 2560, "height": 1600 }
                }),
                caps.clone(),
            ),
            make_ctx(1),
        )
        .await
        .expect("open must succeed");
    assert!(!open_out.is_error);
    assert_eq!(open_out.details_json["viewport"]["width"], 1280);
    assert_eq!(open_out.details_json["viewport"]["height"], 800);

    // 2. Navigate to granted origin
    let nav_out = tool
        .execute(
            make_invocation(
                2,
                BROWSER_TOOL_ID,
                json!({
                    "action": "navigate",
                    "name": "main",
                    "url": "https://portal.example.com/login"
                }),
                caps.clone(),
            ),
            make_ctx(2),
        )
        .await
        .expect("navigate must succeed");
    assert_eq!(
        nav_out.details_json["url"],
        "https://portal.example.com/login"
    );

    // 3. Snapshot -> hierarchical ARIA YAML/markdown with [ref=e1] button & [ref=e2] textbox + readable summary
    let snap_out = tool
        .execute(
            make_invocation(
                3,
                BROWSER_TOOL_ID,
                json!({ "action": "snapshot", "name": "main" }),
                caps.clone(),
            ),
            make_ctx(3),
        )
        .await
        .expect("snapshot must succeed");

    let aria_tree = snap_out.details_json["aria_tree"]
        .as_str()
        .expect("aria_tree string");
    let summary = snap_out.details_json["readable_summary"]
        .as_str()
        .expect("readable_summary string");
    assert!(
        aria_tree.contains("- document \"OMS Portal\":"),
        "got:\n{aria_tree}"
    );
    assert!(
        aria_tree.contains("- heading \"Welcome Back\" [level=1]"),
        "got:\n{aria_tree}"
    );
    assert!(
        aria_tree.contains("- button \"Sign In\" [ref=e1]"),
        "got:\n{aria_tree}"
    );
    assert!(
        aria_tree.contains("- textbox \"Email Address\" [ref=e2] [focused]"),
        "got:\n{aria_tree}"
    );
    assert!(summary.contains("# Welcome Back"), "summary:\n{summary}");
    assert!(
        summary.contains("[ref=e1] button \"Sign In\""),
        "summary:\n{summary}"
    );

    // 4. Click by [ref=e1] -> resolves backendDOMNodeId 101, box center (250, 320), dispatches mouse events
    let click_out = tool
        .execute(
            make_invocation(
                4,
                BROWSER_TOOL_ID,
                json!({ "action": "click", "name": "main", "ref": "e1" }),
                caps.clone(),
            ),
            make_ctx(4),
        )
        .await
        .expect("click by ref=e1 must succeed");
    assert_eq!(click_out.details_json["ref"], "e1");
    assert_eq!(click_out.details_json["x"], 250.0);
    assert_eq!(click_out.details_json["y"], 320.0);

    // 5. Fill [ref=e2] + Press Enter
    let fill_out = tool
        .execute(
            make_invocation(
                5,
                BROWSER_TOOL_ID,
                json!({
                    "action": "fill",
                    "name": "main",
                    "ref": "e2",
                    "value": "hi@oms.dev"
                }),
                caps.clone(),
            ),
            make_ctx(5),
        )
        .await
        .expect("fill ref=e2 must succeed");
    assert_eq!(fill_out.details_json["filled_chars"], 10);

    let press_out = tool
        .execute(
            make_invocation(
                6,
                BROWSER_TOOL_ID,
                json!({ "action": "press", "name": "main", "key": "Enter" }),
                caps.clone(),
            ),
            make_ctx(6),
        )
        .await
        .expect("press Enter must succeed");
    assert_eq!(press_out.details_json["key"], "Enter");

    // 5b. Coordinate click + `type` action
    let coord_click = tool
        .execute(
            make_invocation(
                61,
                BROWSER_TOOL_ID,
                json!({ "action": "click", "name": "main", "x": 320.0, "y": 238.0 }),
                caps.clone(),
            ),
            make_ctx(61),
        )
        .await
        .expect("click by coordinates must succeed");
    assert_eq!(coord_click.details_json["x"], 320.0);
    assert_eq!(coord_click.details_json["y"], 238.0);

    let type_out = tool
        .execute(
            make_invocation(
                62,
                BROWSER_TOOL_ID,
                json!({ "action": "type", "name": "main", "ref": "e2", "text": "+tag" }),
                caps.clone(),
            ),
            make_ctx(62),
        )
        .await
        .expect("type action must succeed");
    assert_eq!(type_out.details_json["typed_chars"], 4);

    // 6. Screenshot (coordinate-safe <= 1280x896)
    let shot_out = tool
        .execute(
            make_invocation(
                7,
                BROWSER_TOOL_ID,
                json!({ "action": "screenshot", "name": "main" }),
                caps.clone(),
            ),
            make_ctx(7),
        )
        .await
        .expect("screenshot must succeed");
    assert_eq!(shot_out.details_json["coordinate_safe"], true);
    assert!(
        shot_out.details_json["width"].as_u64().unwrap()
            <= u64::from(COORDINATE_SAFE_VIEWPORT_WIDTH)
    );
    assert!(
        shot_out.details_json["height"].as_u64().unwrap()
            <= u64::from(COORDINATE_SAFE_VIEWPORT_HEIGHT)
    );
    assert_eq!(shot_out.details_json["media_type"], "image/png");

    // 7. Tabs + Mode switch (`headless` -> `visible` drops managed headless tabs matching upstream `applyBrowserModeChange`)
    let tabs_out = tool
        .execute(
            make_invocation(
                8,
                BROWSER_TOOL_ID,
                json!({ "action": "tabs" }),
                caps.clone(),
            ),
            make_ctx(8),
        )
        .await
        .expect("tabs must succeed");
    assert_eq!(
        tabs_out.details_json["managed_tabs"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    let mode_out = tool
        .execute(
            make_invocation(
                9,
                BROWSER_TOOL_ID,
                json!({ "action": "mode", "mode": "visible" }),
                caps.clone(),
            ),
            make_ctx(9),
        )
        .await
        .expect("mode change must succeed");
    assert_eq!(mode_out.details_json["previous_mode"], "headless");
    assert_eq!(mode_out.details_json["current_mode"], "visible");
    assert_eq!(mode_out.details_json["dropped_tabs"], json!(["main"]));

    // 8. Re-open in visible mode and close cleanly
    let reopen = tool
        .execute(
            make_invocation(
                10,
                BROWSER_TOOL_ID,
                json!({ "action": "open", "name": "vis" }),
                caps.clone(),
            ),
            make_ctx(10),
        )
        .await
        .expect("reopen in visible mode");
    assert_eq!(reopen.details_json["mode"], "visible");
    assert_eq!(
        reopen.details_json["viewport"]["width"],
        COORDINATE_SAFE_VIEWPORT_WIDTH
    );
    assert_eq!(
        reopen.details_json["viewport"]["height"],
        COORDINATE_SAFE_VIEWPORT_HEIGHT
    );

    let close_out = tool
        .execute(
            make_invocation(
                11,
                BROWSER_TOOL_ID,
                json!({ "action": "close", "name": "vis" }),
                caps,
            ),
            make_ctx(11),
        )
        .await
        .expect("close tab");
    assert_eq!(close_out.details_json["closed_tabs"], json!(["vis"]));

    let guard = server.state.lock().expect("mock state");
    assert!(guard.mouse_events.len() >= 6);
    assert_ne!(guard.key_events, [] as [Value; 0]);
}

#[tokio::test]
async fn ssrf_cloud_metadata_and_forbidden_schemes_rejected_fail_closed_before_page_navigate() {
    let server = MockCdpServer::start().await;
    let config = BrowserToolConfig::new(&server.ws_url);
    let mut supervisor = BrowserSupervisor::new(config);

    // Open a blank tab first.
    supervisor
        .open_tab(Some("main"), None, None, None, &[])
        .await
        .expect("open blank tab");

    let blocked_urls = [
        "http://169.254.169.254/latest/meta-data/",
        "http://169.254.170.2/v2/credentials",
        "http://100.100.100.200/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://[fd00:ec2::254]/latest/meta-data/",
        "http://[fe80::1]/admin",
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
        "http://0.0.0.0:8080/",
        "http://[::]:8080/",
        "file:///etc/passwd",
        "chrome://settings",
        "devtools://devtools/bundled/inspector.html",
        "javascript:alert(document.cookie)",
        "data:text/html,<script>alert(1)</script>",
    ];

    for bad_url in blocked_urls {
        // Even if a caller maliciously passes a matching NetworkConnect string, SSRF & scheme
        // filters MUST reject fail-closed before `Page.navigate`!
        let bogus_grant = vec![nav_cap(
            bad_url,
            NetworkProtocol::Http,
            RedirectPolicy::SameOriginOnly,
        )];
        let err = supervisor
            .navigate_tab(Some("main"), bad_url, &bogus_grant)
            .await
            .expect_err(&format!("`{bad_url}` MUST be rejected fail-closed"));
        assert!(
            matches!(
                err,
                BrowserError::SsrfBlocked { .. } | BrowserError::SchemeDenied { .. }
            ),
            "unexpected error variant for `{bad_url}`: {err:?}"
        );
    }

    // Verify ZERO `Page.navigate` commands were ever transmitted over the CDP WebSocket!
    let guard = server.state.lock().expect("mock state");
    let nav_count = guard
        .commands
        .iter()
        .filter(|(method, _)| method == "Page.navigate")
        .count();
    assert_eq!(
        nav_count, 0,
        "SSRF and forbidden schemes must be rejected BEFORE sending Page.navigate"
    );
}

#[tokio::test]
async fn ungranted_origin_rejected_before_page_navigate() {
    let server = MockCdpServer::start().await;
    let policy = BrowserSecurityPolicy::new()
        .with_allowed_origin("https://allowed.example.com")
        .expect("allowed origin");
    let mut supervisor =
        BrowserSupervisor::new(BrowserToolConfig::new(&server.ws_url).with_policy(policy));

    supervisor
        .open_tab(Some("main"), None, None, None, &[])
        .await
        .expect("open blank tab");

    let err = supervisor
        .navigate_tab(Some("main"), "https://ungranted.example.org/secret", &[])
        .await
        .expect_err("ungranted origin must be denied");
    assert!(matches!(err, BrowserError::OriginNotGranted { .. }));

    let guard = server.state.lock().expect("mock state");
    let nav_count = guard
        .commands
        .iter()
        .filter(|(method, _)| method == "Page.navigate")
        .count();
    assert_eq!(nav_count, 0);
}

#[tokio::test]
async fn cross_origin_frame_navigated_redirect_triggers_redirect_origin_denied_and_closes_target_b5()
 {
    let server = MockCdpServer::start_with_redirects(vec![
        (
            "https://trusted.example.com/start".to_owned(),
            vec![
                "https://trusted.example.com/start".to_owned(),
                "https://evil-redirect.example.net/phish".to_owned(),
            ],
        ),
        (
            "https://trusted.example.com/ssrf-hop".to_owned(),
            vec![
                "https://trusted.example.com/ssrf-hop".to_owned(),
                "http://169.254.169.254/latest/meta-data/iam".to_owned(),
            ],
        ),
    ])
    .await;

    let policy = BrowserSecurityPolicy::new()
        .with_allowed_origin("https://trusted.example.com")
        .expect("valid origin");
    let mut supervisor =
        BrowserSupervisor::new(BrowserToolConfig::new(&server.ws_url).with_policy(policy));

    // Case A: Cross-origin redirect to ungranted external domain
    let opened = supervisor
        .open_tab(Some("tab1"), None, None, None, &[])
        .await
        .expect("open tab1");

    let err = supervisor
        .navigate_tab(Some("tab1"), "https://trusted.example.com/start", &[])
        .await
        .expect_err("cross-origin redirect to ungranted domain must fail closed (B5)");
    assert!(
        matches!(err, BrowserError::RedirectOriginDenied { .. }),
        "expected RedirectOriginDenied, got {err:?}"
    );

    // Verify target was immediately closed on the CDP server and dropped from supervisor!
    {
        let guard = server.state.lock().expect("mock state");
        assert!(
            guard.closed_targets.contains(&opened.target_id),
            "compromised target `{}` must be closed immediately on RedirectOriginDenied",
            opened.target_id
        );
    }
    let (managed, _) = supervisor.list_tabs().await.expect("list_tabs");
    assert!(managed.is_empty(), "aborted tab must be removed");

    // Case B: Mid-navigation redirect to cloud metadata SSRF endpoint `169.254.169.254`
    let opened2 = supervisor
        .open_tab(Some("tab2"), None, None, None, &[])
        .await
        .expect("open tab2");
    let err2 = supervisor
        .navigate_tab(Some("tab2"), "https://trusted.example.com/ssrf-hop", &[])
        .await
        .expect_err("redirect to 169.254.169.254 must fail closed (B5)");
    assert!(matches!(err2, BrowserError::RedirectOriginDenied { .. }));
    {
        let guard = server.state.lock().expect("mock state");
        assert!(guard.closed_targets.contains(&opened2.target_id));
    }
}

const PORTAL: &str = "https://portal.example.com";
const METADATA_URL: &str = "http://169.254.169.254/latest/meta-data";

/// Supervisor with one tab named `main` that shows a page on [`PORTAL`]. Returns the target id.
async fn open_portal_tab(server: &MockCdpServer) -> (BrowserSupervisor, String) {
    let policy = BrowserSecurityPolicy::new()
        .with_allowed_origin(PORTAL)
        .expect("valid origin")
        .with_browser_eval(true);
    let mut supervisor =
        BrowserSupervisor::new(BrowserToolConfig::new(&server.ws_url).with_policy(policy));
    let opened = supervisor
        .open_tab(
            Some("main"),
            Some("https://portal.example.com/home"),
            None,
            None,
            &[],
        )
        .await
        .expect("open granted page");
    (supervisor, opened.target_id)
}

/// The tab was closed in the browser and is no longer managed.
async fn assert_tab_dropped(
    server: &MockCdpServer,
    supervisor: &mut BrowserSupervisor,
    target_id: &str,
) {
    let (managed, _) = supervisor.list_tabs().await.expect("list_tabs");
    assert!(managed.is_empty(), "the denied tab must be dropped");
    let guard = server.state.lock().expect("mock state");
    assert!(
        guard.closed_targets.iter().any(|tid| tid == target_id),
        "the denied target must be closed"
    );
}

#[tokio::test]
async fn page_that_redirects_itself_after_load_is_denied_on_every_operation() {
    for operation in [
        "snapshot",
        "screenshot",
        "evaluate",
        "click",
        "type",
        "press",
    ] {
        let server = MockCdpServer::start().await;
        let (mut supervisor, target_id) = open_portal_tab(&server).await;
        supervisor
            .snapshot_tab(Some("main"), AriaSnapshotOptions::default(), &[])
            .await
            .expect("the granted page can be read");

        // The load event is long gone when a script in the page changes its location.
        server
            .state
            .lock()
            .expect("mock state")
            .show_page(&target_id, METADATA_URL);

        let denied = match operation {
            "snapshot" => supervisor
                .snapshot_tab(Some("main"), AriaSnapshotOptions::default(), &[])
                .await
                .map(|_| ()),
            "screenshot" => supervisor
                .capture_screenshot(Some("main"), None, &[])
                .await
                .map(|_| ()),
            "evaluate" => supervisor
                .evaluate_js(Some("main"), "document.body.innerText", &[])
                .await
                .map(|_| ()),
            "click" => supervisor
                .click(Some("main"), None, Some((10.0, 10.0)), &[])
                .await
                .map(|_| ()),
            "type" => supervisor
                .type_text(Some("main"), None, "secret", &[])
                .await
                .map(|_| ()),
            _ => supervisor
                .press_key(Some("main"), None, "Enter", &[])
                .await
                .map(|_| ()),
        };
        assert!(
            matches!(&denied, Err(BrowserError::RedirectOriginDenied { to_url, .. }) if to_url == METADATA_URL),
            "`{operation}` must be denied, got {denied:?}"
        );

        {
            let guard = server.state.lock().expect("mock state");
            assert_eq!(
                guard.command_count("Accessibility.getFullAXTree"),
                1,
                "only the first snapshot may reach the page"
            );
            assert_eq!(guard.command_count("Page.captureScreenshot"), 0);
            assert_eq!(guard.eval_expressions, [] as [String; 0]);
            assert_eq!(guard.mouse_events, [] as [Value; 0]);
            assert_eq!(guard.key_events, [] as [Value; 0]);
        }
        assert_tab_dropped(&server, &mut supervisor, &target_id).await;
    }
}

#[tokio::test]
async fn page_that_redirects_during_a_snapshot_returns_no_content() {
    for pages in [
        vec![METADATA_URL.to_owned()],
        // The page is back on the granted origin by the time the snapshot returns.
        vec![
            METADATA_URL.to_owned(),
            "https://portal.example.com/home".to_owned(),
        ],
    ] {
        let server = MockCdpServer::start().await;
        let (mut supervisor, target_id) = open_portal_tab(&server).await;
        server
            .state
            .lock()
            .expect("mock state")
            .navigate_during_snapshot
            .clone_from(&pages);

        let denied = supervisor
            .snapshot_tab(Some("main"), AriaSnapshotOptions::default(), &[])
            .await
            .expect_err("content read during the redirect must not be returned");
        assert!(
            matches!(denied, BrowserError::RedirectOriginDenied { .. }),
            "{pages:?}: got {denied:?}"
        );
        assert_tab_dropped(&server, &mut supervisor, &target_id).await;
    }
}

#[tokio::test]
async fn text_is_not_typed_into_a_page_reached_by_the_focusing_click() {
    let server = MockCdpServer::start().await;
    let (mut supervisor, target_id) = open_portal_tab(&server).await;
    supervisor
        .snapshot_tab(Some("main"), AriaSnapshotOptions::default(), &[])
        .await
        .expect("snapshot to get refs");
    server.state.lock().expect("mock state").navigate_on_click =
        Some("https://evil.example.net/form".to_owned());

    let denied = supervisor
        .fill(Some("main"), "e2", "hunter2", &[])
        .await
        .expect_err("the click left the granted origin");
    assert!(
        matches!(denied, BrowserError::RedirectOriginDenied { .. }),
        "got {denied:?}"
    );
    assert_eq!(
        server.state.lock().expect("mock state").key_events,
        [] as [Value; 0]
    );
    assert_tab_dropped(&server, &mut supervisor, &target_id).await;
}

#[tokio::test]
async fn tab_without_a_page_and_same_origin_navigation_stay_usable() {
    let server = MockCdpServer::start().await;
    let (mut supervisor, target_id) = open_portal_tab(&server).await;
    server
        .state
        .lock()
        .expect("mock state")
        .show_page(&target_id, "https://portal.example.com/next");
    supervisor
        .snapshot_tab(Some("main"), AriaSnapshotOptions::default(), &[])
        .await
        .expect("a page may move within its granted origin");
    let (managed, _) = supervisor.list_tabs().await.expect("list_tabs");
    assert_eq!(managed[0].url, "https://portal.example.com/next");

    supervisor
        .open_tab(Some("blank"), None, None, None, &[])
        .await
        .expect("open blank tab");
    supervisor
        .snapshot_tab(Some("blank"), AriaSnapshotOptions::default(), &[])
        .await
        .expect("a tab that never navigated stays usable");
}

#[tokio::test]
async fn failed_load_is_judged_by_the_address_that_failed() {
    let server = MockCdpServer::start_with_redirects(vec![(
        "https://portal.example.com/start".to_owned(),
        vec![
            "https://portal.example.com/start".to_owned(),
            "error:https://portal.example.com/down".to_owned(),
        ],
    )])
    .await;
    let (mut supervisor, target_id) = open_portal_tab(&server).await;
    supervisor
        .navigate_tab(Some("main"), "https://portal.example.com/start", &[])
        .await
        .expect("a failed load of a granted address must not close the tab");
    supervisor
        .snapshot_tab(Some("main"), AriaSnapshotOptions::default(), &[])
        .await
        .expect("the error page of a granted address can be read");

    server
        .state
        .lock()
        .expect("mock state")
        .show_page(&target_id, &format!("error:{METADATA_URL}"));
    let denied = supervisor
        .snapshot_tab(Some("main"), AriaSnapshotOptions::default(), &[])
        .await
        .expect_err("the address that failed is not granted");
    assert!(
        matches!(&denied, BrowserError::RedirectOriginDenied { to_url, .. } if to_url == METADATA_URL),
        "got {denied:?}"
    );
    assert_tab_dropped(&server, &mut supervisor, &target_id).await;
}

#[tokio::test]
async fn page_may_move_to_a_blank_page_or_another_granted_origin() {
    let server = MockCdpServer::start().await;
    let policy = BrowserSecurityPolicy::new()
        .with_allowed_origin(PORTAL)
        .expect("valid origin")
        .with_allowed_origin("https://docs.example.com")
        .expect("valid origin")
        .with_allow_data_urls(true);
    let mut supervisor =
        BrowserSupervisor::new(BrowserToolConfig::new(&server.ws_url).with_policy(policy));
    let target_id = supervisor
        .open_tab(
            Some("main"),
            Some("https://portal.example.com/home"),
            None,
            None,
            &[],
        )
        .await
        .expect("open granted page")
        .target_id;

    for page in [
        "about:blank",
        "https://docs.example.com/guide",
        "https://portal.example.com/home",
    ] {
        server
            .state
            .lock()
            .expect("mock state")
            .show_page(&target_id, page);
        supervisor
            .snapshot_tab(Some("main"), AriaSnapshotOptions::default(), &[])
            .await
            .expect("the page is allowed");
        let (managed, _) = supervisor.list_tabs().await.expect("list_tabs");
        assert_eq!(managed[0].url, page);
    }

    // Allowing `data:` URLs for `navigate` does not let a web page lead to one.
    server
        .state
        .lock()
        .expect("mock state")
        .show_page(&target_id, "data:text/html,hello");
    let denied = supervisor
        .snapshot_tab(Some("main"), AriaSnapshotOptions::default(), &[])
        .await
        .expect_err("a web page must not lead to a `data:` page");
    assert!(
        matches!(denied, BrowserError::RedirectOriginDenied { .. }),
        "got {denied:?}"
    );
    assert_tab_dropped(&server, &mut supervisor, &target_id).await;
}

#[tokio::test]
async fn tabs_of_a_browser_that_is_gone_do_not_block_open_or_close() {
    let mut old_browser = MockCdpServer::start().await;
    let new_browser = MockCdpServer::start().await;
    let (mut supervisor, _) = open_portal_tab(&old_browser).await;
    supervisor
        .open_tab(Some("other"), None, None, None, &[])
        .await
        .expect("open second tab");
    old_browser.stop_listening().await;

    supervisor
        .open_tab(Some("main"), None, None, Some(&new_browser.ws_url), &[])
        .await
        .expect("the name is free again, because the old browser is gone");
    let closed = supervisor
        .close_tab(Some("other"), false)
        .await
        .expect("a tab of the old browser is gone too");
    assert_eq!(closed, ["other"]);
    let (managed, targets) = supervisor.list_tabs().await.expect("list_tabs");
    assert_eq!(managed.len(), 1);
    assert_eq!(targets.len(), 1);
}

#[tokio::test]
async fn tab_of_an_old_browser_that_does_not_answer_stays_tracked() {
    let old_browser = MockCdpServer::start().await;
    let new_browser = MockCdpServer::start().await;
    let mut supervisor = BrowserSupervisor::new(
        BrowserToolConfig::new(&old_browser.ws_url).with_command_timeout_ms(500),
    );
    supervisor
        .open_tab(Some("old"), None, None, None, &[])
        .await
        .expect("open tab in the old browser");
    old_browser
        .state
        .lock()
        .expect("mock state")
        .ignore_new_connections = true;
    supervisor
        .open_tab(Some("new"), None, None, Some(&new_browser.ws_url), &[])
        .await
        .expect("open tab in the new browser");

    let error = supervisor
        .close_tab(Some("old"), false)
        .await
        .expect_err("a timeout does not show that the browser is gone");
    assert!(
        matches!(&error, BrowserError::TabNotClosed { tab_names, .. } if *tab_names == ["old"]),
        "got {error:?}"
    );
    let (managed, _) = supervisor.list_tabs().await.expect("list_tabs");
    assert_eq!(managed.len(), 2);
}

#[tokio::test]
async fn tab_of_the_current_browser_stays_tracked_when_connecting_fails() {
    let mut browser = MockCdpServer::start().await;
    let mut unreachable = MockCdpServer::start().await;
    let (mut supervisor, _) = open_portal_tab(&browser).await;
    browser.stop_listening().await;
    unreachable.stop_listening().await;
    browser.state.lock().expect("mock state").hang_up_after = Some("Target.getTargets");
    supervisor.list_tabs().await.expect("list_tabs");
    let error = supervisor
        .open_tab(Some("probe"), None, None, Some(&unreachable.ws_url), &[])
        .await
        .expect_err("nothing is listening");
    assert!(
        matches!(error, BrowserError::CdpTransport(_)),
        "got {error:?}"
    );

    let error = supervisor
        .close_tab(Some("main"), false)
        .await
        .expect_err("the current browser may come back with its tabs");
    assert!(
        matches!(error, BrowserError::TabNotClosed { .. }),
        "got {error:?}"
    );
    let (managed, _) = supervisor.list_tabs().await.expect("list_tabs");
    assert_eq!(managed.len(), 1);
}

#[tokio::test]
async fn tab_that_cannot_be_closed_stays_tracked_until_close_succeeds() {
    let server = MockCdpServer::start().await;
    let (mut supervisor, target_id) = open_portal_tab(&server).await;
    supervisor
        .open_tab(Some("other"), None, None, None, &[])
        .await
        .expect("open second tab");
    server.state.lock().expect("mock state").refuse_close = true;

    let single = supervisor
        .close_tab(Some("main"), false)
        .await
        .expect_err("a refused close must not be reported as done");
    assert!(
        matches!(&single, BrowserError::TabNotClosed { tab_names, .. } if *tab_names == ["main"]),
        "got {single:?}"
    );
    let all = supervisor
        .close_tab(None, true)
        .await
        .expect_err("a refused close must not be reported as done");
    assert!(
        matches!(&all, BrowserError::TabNotClosed { tab_names, .. } if *tab_names == ["main", "other"]),
        "got {all:?}"
    );
    // Opening the same name again would replace, and so forget, the tab that is still open.
    let reopen = supervisor
        .open_tab(Some("main"), None, None, None, &[])
        .await
        .expect_err("the open tab must not be replaced");
    assert!(
        matches!(reopen, BrowserError::TabNotClosed { .. }),
        "got {reopen:?}"
    );

    let (managed, _) = supervisor.list_tabs().await.expect("list_tabs");
    let names: Vec<&str> = managed.iter().map(|tab| tab.name.as_str()).collect();
    assert_eq!(names, ["main", "other"]);
    assert_eq!(managed[0].target_id, target_id);

    server.state.lock().expect("mock state").refuse_close = false;
    let closed = supervisor
        .close_tab(None, true)
        .await
        .expect("retry closes the tabs");
    assert_eq!(closed, ["main", "other"]);
    let (managed, targets) = supervisor.list_tabs().await.expect("list_tabs");
    assert_eq!(managed, [] as [oms_tool_browser::ManagedTabSummary; 0]);
    assert_eq!(targets, [] as [oms_tool_browser::CdpTargetInfo; 0]);
}

#[tokio::test]
async fn mode_change_reports_and_keeps_tabs_that_cannot_be_closed() {
    let server = MockCdpServer::start().await;
    let tool = BrowserTool::new(BrowserToolConfig::new(&server.ws_url));
    let run = |call_id: u64, args: Value| {
        tool.execute(
            make_invocation(call_id, BROWSER_TOOL_ID, args, Vec::new()),
            make_ctx(call_id),
        )
    };
    run(1, json!({ "action": "open", "name": "stuck" }))
        .await
        .expect("open tab");
    server.state.lock().expect("mock state").refuse_close = true;

    let mode = run(2, json!({ "action": "mode", "mode": "visible" }))
        .await
        .expect("the mode still changes");
    assert_eq!(mode.details_json["current_mode"], "visible");
    assert_eq!(mode.details_json["dropped_tabs"], json!([]));
    assert_eq!(mode.details_json["tabs_not_closed"], json!(["stuck"]));
    assert!(
        matches!(&mode.content_blocks[0], ContentBlock::Text { text } if text.contains("stuck")),
        "the text must name the tab: {:?}",
        mode.content_blocks
    );

    server.state.lock().expect("mock state").refuse_close = false;
    let close = run(3, json!({ "action": "close", "name": "stuck" }))
        .await
        .expect("the kept tab can be closed later");
    assert_eq!(close.details_json["closed_tabs"], json!(["stuck"]));
}

#[tokio::test]
async fn denied_page_that_cannot_be_closed_stays_tracked_and_unreadable() {
    let server = MockCdpServer::start().await;
    let (mut supervisor, target_id) = open_portal_tab(&server).await;
    {
        let mut guard = server.state.lock().expect("mock state");
        guard.show_page(&target_id, METADATA_URL);
        guard.refuse_close = true;
    }

    for _ in 0..2 {
        let denied = supervisor
            .snapshot_tab(Some("main"), AriaSnapshotOptions::default(), &[])
            .await
            .expect_err("the page must stay unreadable");
        assert!(
            matches!(&denied, BrowserError::RedirectOriginDenied { reason, .. } if reason.contains("may still be open")),
            "got {denied:?}"
        );
    }
    let (managed, _) = supervisor.list_tabs().await.expect("list_tabs");
    assert_eq!(managed.len(), 1);
}

#[tokio::test]
async fn closing_a_tab_the_user_already_closed_succeeds() {
    let server = MockCdpServer::start().await;
    let (mut supervisor, _) = open_portal_tab(&server).await;
    {
        let mut guard = server.state.lock().expect("mock state");
        guard.open_targets.clear();
        guard.refuse_close = true;
    }
    let closed = supervisor
        .close_tab(Some("main"), false)
        .await
        .expect("the target is gone, so the tab is closed");
    assert_eq!(closed, ["main"]);
}

#[tokio::test]
async fn allowlisted_cross_origin_redirect_succeeds_only_when_explicitly_authorized() {
    let server = MockCdpServer::start_with_redirects(vec![(
        "https://app.example.com/dashboard".to_owned(),
        vec![
            "https://app.example.com/dashboard".to_owned(),
            "https://sso.example.com/oauth/authorize".to_owned(),
        ],
    )])
    .await;

    let mut supervisor = BrowserSupervisor::new(BrowserToolConfig::new(&server.ws_url));
    let caps = vec![
        nav_cap(
            "https://app.example.com",
            NetworkProtocol::Https,
            RedirectPolicy::AllowListedOrigins {
                origins: vec!["https://sso.example.com".to_owned()],
            },
        ),
        nav_cap(
            "https://sso.example.com",
            NetworkProtocol::Https,
            RedirectPolicy::SameOriginOnly,
        ),
    ];

    supervisor
        .open_tab(Some("sso"), None, None, None, &caps)
        .await
        .expect("open tab");
    let summary = supervisor
        .navigate_tab(Some("sso"), "https://app.example.com/dashboard", &caps)
        .await
        .expect("explicitly allowlisted + granted SSO redirect must succeed");
    assert_eq!(summary.url, "https://sso.example.com/oauth/authorize");
    assert_eq!(summary.origin.as_deref(), Some("https://sso.example.com"));

    // The sign-in page can be read, and may send the tab back to the app that was opened.
    for page in [
        "https://sso.example.com/oauth/consent",
        "https://app.example.com/dashboard",
    ] {
        server
            .state
            .lock()
            .expect("mock state")
            .show_page(&summary.target_id, page);
        supervisor
            .snapshot_tab(Some("sso"), AriaSnapshotOptions::default(), &caps)
            .await
            .expect("both origins are authorized for this navigation");
    }
}

#[tokio::test]
async fn evaluate_denied_without_browser_eval_and_allowed_when_explicitly_granted() {
    let authority = classify_browser_action(BrowserActionKind::Evaluate);
    assert_eq!(authority.scheduling_class, SchedulingClass::Exec);
    assert_eq!(authority.approval_severity, ApprovalSeverity::High);
    assert!(authority.requires_browser_eval);

    let server = MockCdpServer::start().await;
    let tool = BrowserTool::new(BrowserToolConfig::new(&server.ws_url));

    let read_nav_only_caps = vec![
        nav_cap(
            "https://portal.example.com",
            NetworkProtocol::Https,
            RedirectPolicy::SameOriginOnly,
        ),
        process_cap(BROWSER_NAV_CAPABILITY_HANDLE),
    ];

    tool.execute(
        make_invocation(
            1,
            BROWSER_TOOL_ID,
            json!({
                "action": "open",
                "name": "main",
                "url": "https://portal.example.com/"
            }),
            read_nav_only_caps.clone(),
        ),
        make_ctx(1),
    )
    .await
    .expect("open with nav capability");

    // 1. `evaluate` with only read/navigation capability MUST be denied fail-closed!
    let denied = tool
        .execute(
            make_invocation(
                2,
                BROWSER_TOOL_ID,
                json!({
                    "action": "evaluate",
                    "name": "main",
                    "expression": "document.title"
                }),
                read_nav_only_caps,
            ),
            make_ctx(2),
        )
        .await
        .expect_err("evaluate without BrowserEval must fail closed");
    assert!(
        matches!(&denied, SdkError::CapabilityDenied(msg) if msg.contains("EvalCapabilityDenied")),
        "got: {denied:?}"
    );
    assert!(
        server.state.lock().unwrap().eval_expressions.is_empty(),
        "Runtime.evaluate must NOT be sent when BrowserEval is missing"
    );

    // 2. Granting explicit `browser-eval` unlocks `evaluate`!
    let eval_caps = vec![process_cap(BROWSER_EVAL_CAPABILITY_HANDLE)];
    let ok = tool
        .execute(
            make_invocation(
                3,
                BROWSER_TOOL_ID,
                json!({
                    "action": "evaluate",
                    "name": "main",
                    "expression": "document.title"
                }),
                eval_caps,
            ),
            make_ctx(3),
        )
        .await
        .expect("evaluate with explicit BrowserEval capability must succeed");
    assert_eq!(ok.details_json["value"], "eval-ok:document.title");
}

#[test]
fn aria_snapshot_compiler_and_ref_selector_formats() {
    assert_eq!(parse_aria_ref_selector("e1").as_deref(), Some("e1"));
    assert_eq!(parse_aria_ref_selector("@e12").as_deref(), Some("e12"));
    assert_eq!(
        parse_aria_ref_selector("aria-ref=e3").as_deref(),
        Some("e3")
    );
    assert_eq!(
        parse_aria_ref_selector("aria-ref/e4").as_deref(),
        Some("e4")
    );
    assert_eq!(parse_aria_ref_selector("ariaref/e5").as_deref(), Some("e5"));
    assert_eq!(parse_aria_ref_selector("[ref=e6]").as_deref(), Some("e6"));
    assert_eq!(parse_aria_ref_selector("div.button"), None);

    let nodes = vec![
        RawCdpAxNode {
            node_id: "root".to_owned(),
            parent_id: None,
            ignored: false,
            role: Some(RawCdpAxValue {
                value_type: "role".to_owned(),
                value: json!("RootWebArea"),
            }),
            name: Some(RawCdpAxValue {
                value_type: "string".to_owned(),
                value: json!("Docs"),
            }),
            description: None,
            value: None,
            properties: Vec::new(),
            child_ids: vec!["wrap".to_owned(), "para".to_owned()],
            backend_dom_node_id: Some(1),
            bounds: None,
        },
        RawCdpAxNode {
            node_id: "wrap".to_owned(),
            parent_id: Some("root".to_owned()),
            ignored: false,
            role: Some(RawCdpAxValue {
                value_type: "role".to_owned(),
                value: json!("generic"),
            }),
            name: None,
            description: None,
            value: None,
            properties: Vec::new(),
            child_ids: vec!["lnk".to_owned()],
            backend_dom_node_id: None,
            bounds: None,
        },
        RawCdpAxNode {
            node_id: "lnk".to_owned(),
            parent_id: Some("wrap".to_owned()),
            ignored: false,
            role: Some(RawCdpAxValue {
                value_type: "role".to_owned(),
                value: json!("link"),
            }),
            name: Some(RawCdpAxValue {
                value_type: "string".to_owned(),
                value: json!("Read RFC"),
            }),
            description: None,
            value: None,
            properties: Vec::new(),
            child_ids: Vec::new(),
            backend_dom_node_id: Some(42),
            bounds: Some(AriaElementBox {
                x: 10.0,
                y: 20.0,
                width: 100.0,
                height: 30.0,
            }),
        },
        RawCdpAxNode {
            node_id: "para".to_owned(),
            parent_id: Some("root".to_owned()),
            ignored: false,
            role: Some(RawCdpAxValue {
                value_type: "role".to_owned(),
                value: json!("paragraph"),
            }),
            name: Some(RawCdpAxValue {
                value_type: "string".to_owned(),
                value: json!("Pure static paragraph"),
            }),
            description: None,
            value: None,
            properties: Vec::new(),
            child_ids: Vec::new(),
            backend_dom_node_id: None,
            bounds: None,
        },
    ];

    let compact_interactive = compile_aria_snapshot(
        &nodes,
        AriaSnapshotOptions {
            interactive_only: true,
            compact: true,
            max_depth: None,
        },
    );
    assert_eq!(compact_interactive.interactive_count, 1);
    assert!(
        compact_interactive
            .aria_tree
            .contains("- link \"Read RFC\" [ref=e1]")
    );
    assert!(
        !compact_interactive
            .aria_tree
            .contains("Pure static paragraph")
    );
    assert!(!compact_interactive.aria_tree.contains("- generic"));
}

#[tokio::test]
async fn confined_protobuf_stdio_rpc_roundtrip_over_binary() {
    let server = MockCdpServer::start().await;
    let bin = PathBuf::from(env!("CARGO_BIN_EXE_oms-tool-browser"));
    let args = [
        "--connection-epoch",
        "7",
        "--cdp-ws-url",
        server.ws_url.as_str(),
        "--allow-origin",
        "https://portal.example.com",
    ];

    let limits = WireLimits::default();
    let host_info = default_handshake_info(
        "oms-browser-test-host",
        "0.1.0",
        TrustClass::TrustedStatic,
        &[ContractSlot::Tool],
        &limits,
    );

    // Run inside OS confinement when this system supports it. The sandbox of Windows cannot reach
    // the mock browser, because it blocks connections to the same machine.
    let mut confined_child = if cfg!(unix) && probe_confinement_support().is_ok() {
        let policy =
            ConfinementPolicy::new(&bin, "oms-tool-browser-rpc-test").with_allow_network(true);
        Some(spawn_confined(&policy, args).expect("spawn confined oms-tool-browser"))
    } else {
        None
    };

    let mut plain_child = if confined_child.is_none() {
        Some(
            tokio::process::Command::new(&bin)
                .args(args)
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .kill_on_drop(true)
                .spawn()
                .expect("spawn oms-tool-browser"),
        )
    } else {
        None
    };

    let client = if let Some(child) = &mut confined_child {
        RpcToolClient::connect(
            child.take_stdout().expect("stdout"),
            child.take_stdin().expect("stdin"),
            ConnectionEpoch::new(7),
            host_info,
            Arc::new(DenyAllHostCapProxy::new("unused in browser test")),
            limits,
            WireDeadlines::default(),
        )
        .await
        .expect("confined RPC handshake must succeed")
    } else {
        RpcToolClient::from_child(
            plain_child.as_mut().unwrap(),
            ConnectionEpoch::new(7),
            host_info,
            Arc::new(DenyAllHostCapProxy::new("unused in browser test")),
            limits,
            WireDeadlines::default(),
        )
        .await
        .expect("RPC handshake must succeed")
    };

    assert_eq!(client.peer_info().module_id, MODULE_ID);

    let tools = client.list_tools().await.expect("list_tools");
    assert_eq!(tools.len(), 2);
    let eval_desc = tools
        .iter()
        .find(|descriptor| descriptor.tool_id == BROWSER_EVALUATE_TOOL_ID)
        .expect("browser_evaluate tool advertised");
    assert_eq!(eval_desc.scheduling_class, SchedulingClass::Exec);
    assert_eq!(eval_desc.approval_severity, ApprovalSeverity::High);

    let nav_grants = vec![
        nav_cap(
            "https://portal.example.com",
            NetworkProtocol::Https,
            RedirectPolicy::SameOriginOnly,
        ),
        process_cap(BROWSER_NAV_CAPABILITY_HANDLE),
    ];

    // Open + navigate + snapshot + click over confined Protobuf stdio RPC!
    let open_res = client
        .invoke_tool(make_invocation(
            100,
            BROWSER_TOOL_ID,
            json!({
                "action": "open",
                "name": "rpc",
                "url": "https://portal.example.com/app"
            }),
            nav_grants.clone(),
        ))
        .await
        .expect("RPC open+navigate must succeed");
    assert!(!open_res.is_error);
    assert!(matches!(
        &open_res.content_blocks[0],
        ContentBlock::Text { text } if text.contains("https://portal.example.com/app")
    ));

    let snap_res = client
        .invoke_tool(make_invocation(
            101,
            BROWSER_TOOL_ID,
            json!({ "action": "snapshot", "name": "rpc" }),
            nav_grants.clone(),
        ))
        .await
        .expect("RPC snapshot must succeed");
    assert_eq!(snap_res.details_json["interactive_count"], 2);

    let click_res = client
        .invoke_tool(make_invocation(
            102,
            BROWSER_TOOL_ID,
            json!({ "action": "click", "name": "rpc", "ref": "e1" }),
            nav_grants.clone(),
        ))
        .await
        .expect("RPC click ref=e1 must succeed");
    assert_eq!(click_res.details_json["ref"], "e1");

    // Verify `evaluate` over RPC is rejected when caller lacks `browser-eval`!
    let eval_err = client
        .invoke_tool(make_invocation(
            103,
            BROWSER_EVALUATE_TOOL_ID,
            json!({ "name": "rpc", "expression": "1 + 1" }),
            nav_grants.clone(),
        ))
        .await
        .expect_err("RPC browser_evaluate without BrowserEval must fail closed");
    assert!(matches!(eval_err, SdkError::CapabilityDenied(_)));

    // Verify SSRF over RPC is rejected fail-closed!
    let ssrf_err = client
        .invoke_tool(make_invocation(
            104,
            BROWSER_TOOL_ID,
            json!({
                "action": "navigate",
                "name": "rpc",
                "url": "http://169.254.169.254/latest/meta-data/"
            }),
            nav_grants,
        ))
        .await
        .expect_err("RPC SSRF navigation must fail closed");
    assert!(matches!(ssrf_err, SdkError::CapabilityDenied(_)));

    client.shutdown();
    drop(client);

    if let Some(mut child) = confined_child {
        let status = tokio::time::timeout(Duration::from_secs(5), child.wait())
            .await
            .expect("confined child exits cleanly")
            .expect("wait confined");
        assert!(
            status.success(),
            "expected clean confined exit, got {status}"
        );
    } else if let Some(mut child) = plain_child {
        let status = tokio::time::timeout(Duration::from_secs(5), child.wait())
            .await
            .expect("child exits cleanly")
            .expect("wait child");
        assert!(status.success(), "expected clean exit, got {status}");
    }
}

#[tokio::test]
async fn a_wrong_browser_address_does_not_replace_the_current_connection() {
    let browser = MockCdpServer::start().await;
    let mut unreachable = MockCdpServer::start().await;
    unreachable.stop_listening().await;
    let (mut supervisor, _) = open_portal_tab(&browser).await;
    supervisor
        .open_tab(Some("probe"), None, None, Some(&unreachable.ws_url), &[])
        .await
        .expect_err("nothing is listening");
    supervisor
        .open_tab(Some("next"), None, None, None, &[])
        .await
        .expect("the first browser still answers");
    supervisor
        .snapshot_tab(None, AriaSnapshotOptions::default(), &[])
        .await
        .expect("its tab still works");
}

#[tokio::test]
async fn a_tab_is_used_in_the_browser_that_it_belongs_to() {
    let old_browser = MockCdpServer::start().await;
    let new_browser = MockCdpServer::start().await;
    let (mut supervisor, _) = open_portal_tab(&old_browser).await;
    supervisor
        .open_tab(Some("new"), None, None, Some(&new_browser.ws_url), &[])
        .await
        .expect("open tab in the new browser");
    supervisor
        .press_key(None, None, "Enter", &[])
        .await
        .expect("the old browser is still connected");
    let keys = |browser: &MockCdpServer| {
        let state = browser.state.lock().expect("mock state");
        state.key_events.len()
    };
    assert_eq!((keys(&old_browser), keys(&new_browser)), (2, 0));
}

#[tokio::test]
async fn a_tab_is_not_used_after_the_connection_that_checks_it_has_ended() {
    let browser = MockCdpServer::start().await;
    let (mut supervisor, _) = open_portal_tab(&browser).await;
    browser.state.lock().expect("mock state").hang_up_after = Some("Target.getTargets");
    supervisor.list_tabs().await.expect("list_tabs");
    // The browser accepts new connections, but no request guard is on them.
    let reconnect = async {
        // The client notices the end of the old connection a little later.
        while supervisor
            .open_tab(Some("other"), None, None, None, &[])
            .await
            .is_err()
        {}
    };
    tokio::time::timeout(Duration::from_secs(20), reconnect)
        .await
        .expect("reconnect");
    let navigations = || {
        let state = browser.state.lock().expect("mock state");
        state.command_count("Page.navigate")
    };
    let before = navigations();
    let error = supervisor
        .navigate_tab(None, "https://portal.example.com/next", &[])
        .await
        .expect_err("nobody would check the requests");
    assert!(
        matches!(&error, BrowserError::CdpTransport(reason) if reason.contains("open it again")),
        "got {error:?}"
    );
    assert_eq!(navigations(), before);
}

#[tokio::test]
async fn a_browser_that_ends_while_a_page_loads_is_reported() {
    let browser = MockCdpServer::start().await;
    let (mut supervisor, _) = open_portal_tab(&browser).await;
    browser.state.lock().expect("mock state").hang_up_after = Some("Page.navigate");
    let error = supervisor
        .navigate_tab(None, "https://portal.example.com/next", &[])
        .await
        .expect_err("the page never arrived");
    assert!(
        matches!(error, BrowserError::ConnectionLost(_)),
        "got {error:?}"
    );
}

#[tokio::test]
async fn a_dropped_client_closes_its_connection() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let ws_url = format!("ws://{}", listener.local_addr().expect("local address"));
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let mut ws = tokio_tungstenite::accept_async(tcp)
            .await
            .expect("handshake");
        while let Some(Ok(_)) = ws.next().await {}
    });
    let client = CdpClient::connect(&ws_url, Duration::from_secs(5))
        .await
        .expect("connect");
    drop(client);
    tokio::time::timeout(Duration::from_secs(10), server)
        .await
        .expect("the connection must end")
        .expect("the server saw the end");
}

#[tokio::test]
async fn a_cancelled_call_ends_at_once_and_frees_the_browser() {
    tokio::time::timeout(Duration::from_secs(20), cancel_running_calls())
        .await
        .expect("no call may wait for its timeout");
}

async fn cancel_running_calls() {
    let browser = MockCdpServer::start().await;
    let policy = BrowserSecurityPolicy::new().with_browser_eval(true);
    let config = BrowserToolConfig::new(&browser.ws_url)
        .with_policy(policy)
        .with_command_timeout_ms(600_000);
    let tool = BrowserTool::new(config);
    let start = |args: Value, unanswered: &'static str| {
        browser.state.lock().expect("mock state").unanswered = vec![unanswered];
        let (cancel, signal) = CancelSignal::channel();
        let mut ctx = make_ctx(1);
        ctx.cancel = signal;
        let tool = tool.clone();
        let call = tokio::spawn(async move {
            let invocation = make_invocation(1, BROWSER_TOOL_ID, args, Vec::new());
            tool.execute(invocation, ctx).await
        });
        (cancel, call)
    };
    let received = async |method: &str| {
        let count = || {
            let state = browser.state.lock().expect("mock state");
            state.command_count(method)
        };
        while count() == 0 {
            tokio::task::yield_now().await;
        }
    };

    // A tab that is not finished is closed again.
    let (cancel, call) = start(json!({ "action": "open" }), "Page.enable");
    received("Page.enable").await;
    cancel.send_replace(true);
    let error = call.await.expect("join").expect_err("cancelled");
    assert!(matches!(error, SdkError::Cancelled(_)), "got {error:?}");
    received("Target.closeTarget").await;

    let (_cancel, call) = start(json!({ "action": "open" }), "none");
    call.await.expect("join").expect("the browser is free");
    let script = json!({ "action": "evaluate", "code": "new Promise(() => {})" });
    let (cancel, call) = start(script, "Runtime.evaluate");
    received("Runtime.evaluate").await;
    cancel.send_replace(true);
    let error = call.await.expect("join").expect_err("cancelled");
    assert!(matches!(error, SdkError::Cancelled(_)), "got {error:?}");
}

#[tokio::test]
async fn filling_a_field_replaces_all_of_its_text() {
    let browser = MockCdpServer::start().await;
    let (mut supervisor, _) = open_portal_tab(&browser).await;
    supervisor
        .snapshot_tab(None, AriaSnapshotOptions::default(), &[])
        .await
        .expect("snapshot");
    supervisor.fill(None, "e2", "a.b", &[]).await.expect("fill");
    let state = browser.state.lock().expect("mock state");
    let pressed: Vec<(&Value, &Value, &Value)> = state
        .key_events
        .iter()
        .filter(|event| event["type"] != "keyUp")
        .map(|event| {
            (
                &event["commands"],
                &event["key"],
                &event["windowsVirtualKeyCode"],
            )
        })
        .collect();
    let none = &Value::Null;
    assert_eq!(
        pressed,
        [
            (&json!(["selectAll"]), &json!("a"), &json!(65)),
            (none, &json!("Backspace"), &json!(8)),
            (none, &json!("a"), &json!(65)),
            // 46 would be the Delete key.
            (none, &json!("."), none),
            (none, &json!("b"), &json!(66)),
        ]
    );
}

#[tokio::test]
async fn an_element_is_scrolled_to_and_never_guessed() {
    let browser = MockCdpServer::start().await;
    let (mut supervisor, _) = open_portal_tab(&browser).await;
    supervisor
        .snapshot_tab(None, AriaSnapshotOptions::default(), &[])
        .await
        .expect("snapshot");
    supervisor
        .click(None, Some("e1"), None, &[])
        .await
        .expect("click");
    let clicks = || {
        let state = browser.state.lock().expect("mock state");
        assert_eq!(
            state.command_count("DOM.scrollIntoViewIfNeeded"),
            state.command_count("DOM.getContentQuads")
        );
        state.mouse_events.len()
    };
    let before = clicks();
    browser.state.lock().expect("mock state").without_boxes = true;
    let error = supervisor
        .click(None, Some("e1"), None, &[])
        .await
        .expect_err("the element is not shown");
    assert!(
        matches!(&error, BrowserError::InvalidArgument(reason) if reason.contains("not visible")),
        "got {error:?}"
    );
    assert_eq!(clicks(), before);
}

#[tokio::test]
async fn an_element_higher_than_the_viewport_is_clicked_where_it_is_visible() {
    let browser = MockCdpServer::start().await;
    let (mut supervisor, _) = open_portal_tab(&browser).await;
    supervisor
        .snapshot_tab(None, AriaSnapshotOptions::default(), &[])
        .await
        .expect("snapshot");
    let show_at = |top: f64, bottom: f64| {
        let quad = [200.0, top, 440.0, top, 440.0, bottom, 200.0, bottom];
        browser.state.lock().expect("mock state").content_quads = Some(vec![quad]);
    };

    show_at(100.0, 3000.0);
    let clicked = supervisor
        .click(None, Some("e2"), None, &[])
        .await
        .expect("a part of the editor is visible");
    let height = f64::from(supervisor.config().default_viewport.height);
    assert_eq!(clicked["x"], 320.0);
    assert_eq!(clicked["y"], f64::midpoint(100.0, height));

    show_at(-500.0, -100.0);
    let error = supervisor.click(None, Some("e2"), None, &[]).await;
    assert!(
        matches!(&error, Err(BrowserError::InvalidArgument(reason)) if reason.contains("`e2` is not visible")),
        "got {error:?}"
    );
}

#[tokio::test]
async fn a_high_element_in_a_scrolled_area_is_never_clicked_outside_of_it() {
    let browser = MockCdpServer::start().await;
    let (mut supervisor, _) = open_portal_tab(&browser).await;
    supervisor
        .snapshot_tab(None, AriaSnapshotOptions::default(), &[])
        .await
        .expect("snapshot");
    let show_at = |top: f64, bottom: f64| {
        let mut state = browser.state.lock().expect("mock state");
        state.content_quads = Some(vec![[200.0, top, 440.0, top, 440.0, bottom, 200.0, bottom]]);
        state.reachable = Some(([200.0, 100.0, 440.0, 300.0], "<footer>"));
    };

    // The browser scrolled the center of the editor into the middle of the area.
    show_at(-1300.0, 1700.0);
    let clicked = supervisor
        .click(None, Some("e2"), None, &[])
        .await
        .expect("the center is visible");
    assert_eq!(clicked["x"], 320.0);
    assert_eq!(clicked["y"], 200.0);
    let before = browser
        .state
        .lock()
        .expect("mock state")
        .mouse_events
        .clone();

    // The editor was visible in part, so the browser did not scroll.
    show_at(100.0, 3100.0);
    let error = supervisor
        .fill(None, "e2", "text", &[])
        .await
        .expect_err("the point is below the area");
    assert!(
        matches!(&error, BrowserError::InvalidArgument(reason) if reason.contains("`<footer>`")),
        "got {error:?}"
    );
    let state = browser.state.lock().expect("mock state");
    assert_eq!(state.mouse_events, before);
    assert_eq!(state.key_events, [] as [Value; 0]);
}

#[tokio::test]
async fn a_covered_element_is_not_clicked() {
    let browser = MockCdpServer::start().await;
    let (mut supervisor, _) = open_portal_tab(&browser).await;
    supervisor
        .snapshot_tab(None, AriaSnapshotOptions::default(), &[])
        .await
        .expect("snapshot");
    let cover = "<div id=\"cookies\">";
    browser.state.lock().expect("mock state").reachable = Some(([0.0; 4], cover));

    for error in [
        supervisor.click(None, Some("e1"), None, &[]).await,
        supervisor.type_text(None, Some("e2"), "text", &[]).await,
        supervisor.fill(None, "e2", "text", &[]).await,
        supervisor.press_key(None, Some("e2"), "Enter", &[]).await,
    ] {
        assert!(
            matches!(&error, Err(BrowserError::InvalidArgument(reason)) if reason.contains(cover)),
            "got {error:?}"
        );
    }
    let state = browser.state.lock().expect("mock state");
    assert_eq!(state.mouse_events, [] as [Value; 0]);
    assert_eq!(state.key_events, [] as [Value; 0]);
}

#[tokio::test]
async fn a_link_on_several_lines_is_clicked_on_the_first_line_that_can_be_reached() {
    let browser = MockCdpServer::start().await;
    let (mut supervisor, _) = open_portal_tab(&browser).await;
    supervisor
        .snapshot_tab(None, AriaSnapshotOptions::default(), &[])
        .await
        .expect("snapshot");
    let line = |left: f64, top: f64| {
        let (right, bottom) = (left + 100.0, top + 20.0);
        [left, top, right, top, right, bottom, left, bottom]
    };
    {
        let mut state = browser.state.lock().expect("mock state");
        // The first line is above the viewport, and a header covers the second one.
        state.content_quads = Some(vec![
            line(300.0, -40.0),
            line(0.0, 0.0),
            line(0.0, 40.0),
            line(0.0, 80.0),
        ]);
        state.reachable = Some(([0.0, 30.0, 1280.0, 896.0], "<header>"));
    }
    let clicked = supervisor
        .click(None, Some("e1"), None, &[])
        .await
        .expect("two lines can be reached");
    assert_eq!(clicked["x"], 50.0);
    assert_eq!(clicked["y"], 50.0);
}

#[tokio::test]
async fn an_element_without_size_is_not_clicked() {
    let browser = MockCdpServer::start().await;
    let (mut supervisor, _) = open_portal_tab(&browser).await;
    supervisor
        .snapshot_tab(None, AriaSnapshotOptions::default(), &[])
        .await
        .expect("snapshot");
    browser.state.lock().expect("mock state").content_quads = Some(vec![[50.0; 8]]);
    let error = supervisor.click(None, Some("e1"), None, &[]).await;
    assert!(
        matches!(&error, Err(BrowserError::InvalidArgument(reason)) if reason.contains("not visible")),
        "got {error:?}"
    );
    let state = browser.state.lock().expect("mock state");
    assert_eq!(state.mouse_events, [] as [Value; 0]);
}

#[tokio::test]
async fn a_link_that_the_browser_lists_after_many_rows_keeps_its_ref() {
    let browser = MockCdpServer::start().await;
    let (mut supervisor, _) = open_portal_tab(&browser).await;
    let node = |id: usize, parent: Option<&str>, role: &str| {
        json!({
            "nodeId": id.to_string(),
            "parentId": parent,
            "role": { "value": role },
        })
    };
    let mut nodes = vec![node(0, None, "RootWebArea")];
    nodes.extend((1..=50_001).map(|id| node(id, Some("0"), "row")));
    nodes.push(node(50_002, Some("1"), "link"));
    browser.state.lock().expect("mock state").ax_nodes = Some(nodes);

    let snapshot = supervisor
        .snapshot_tab(None, AriaSnapshotOptions::default(), &[])
        .await
        .expect("snapshot");
    assert_eq!(snapshot.refs["e1"].node_id, "50002");
}

#[tokio::test]
async fn a_page_that_floods_the_request_guard_loses_its_tab() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let ws_url = format!("ws://{}", listener.local_addr().expect("local address"));
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let mut ws = tokio_tungstenite::accept_async(tcp)
            .await
            .expect("handshake");
        while let Some(Ok(message)) = ws.next().await {
            let Message::Text(text) = message else {
                continue;
            };
            let command: Value = serde_json::from_str(&text).expect("JSON");
            // The guard waits for the answer of this worker while the requests pile up.
            if command["sessionId"] == "worker" {
                continue;
            }
            let result = match command["method"].as_str().expect("method") {
                "Target.createTarget" => json!({ "targetId": "tab" }),
                "Target.attachToTarget" => json!({ "sessionId": "tab" }),
                "Page.getFrameTree" => {
                    json!({ "frameTree": { "frame": { "id": "main", "url": "about:blank" } } })
                }
                _ => json!({}),
            };
            let mut messages = vec![json!({ "id": command["id"], "result": result })];
            if command["method"] == "Emulation.setDeviceMetricsOverride" {
                messages.push(json!({
                    "method": "Target.attachedToTarget",
                    "sessionId": "tab",
                    "params": { "sessionId": "worker", "targetInfo": { "type": "worker" } },
                }));
                messages.extend((0..5_000).map(|id| {
                    json!({
                        "method": "Fetch.requestPaused",
                        "sessionId": "tab",
                        "params": { "requestId": id.to_string(), "request": { "url": "data:," } },
                    })
                }));
            }
            for message in messages {
                if ws
                    .send(Message::Text(message.to_string().into()))
                    .await
                    .is_err()
                {
                    return;
                }
            }
        }
    });
    let mut supervisor =
        BrowserSupervisor::new(BrowserToolConfig::new(&ws_url).with_command_timeout_ms(500));
    supervisor
        .open_tab(None, None, None, None, &[])
        .await
        .expect("open");
    let reason = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let pressed = supervisor.press_key(None, None, "Enter", &[]).await;
            if let Err(BrowserError::CdpTransport(reason)) = pressed {
                break reason;
            }
        }
    })
    .await
    .expect("the tab must become unusable");
    assert!(reason.contains("too many at once"), "{reason}");
    server.abort();
}

#[test]
fn ssrf_blocks_ipv4_private_loopback_cgnat_reserved_and_all_ipv6_embeddings_and_hostnames() {
    let blocked_by_default = [
        // IPv4 loopback & RFC1918
        "http://127.0.0.1/",
        "http://127.255.255.254:8080/",
        "http://10.0.0.1/",
        "http://172.16.0.1/",
        "http://172.31.255.254/",
        "http://192.168.1.1/",
        // IPv4 CGNAT (100.64.0.0/10), IETF protocol (192.0.0.0/24), benchmarking (198.18.0.0/15), reserved (240.0.0.0/4)
        "http://100.64.0.1/",
        "http://100.127.255.254/",
        "http://192.0.0.1/",
        "http://198.18.0.1/",
        "http://198.19.255.254/",
        "http://240.0.0.1/",
        "http://254.254.254.254/",
        // IPv6 loopback, ULA (fc00::/7), site-local (fec0::/10)
        "http://[::1]:8080/",
        "http://[fc00::1]/",
        "http://[fd12:3456:789a::1]/",
        "http://[fec0::1]/",
        // IPv6 IPv4-mapped (::ffff:0:0/96)
        "http://[::ffff:127.0.0.1]/",
        "http://[::ffff:10.0.0.1]/",
        "http://[::ffff:100.64.0.1]/",
        // IPv6 deprecated IPv4-compatible (::/96)
        "http://[::169.254.169.254]/",
        "http://[::127.0.0.1]/",
        "http://[::10.0.0.1]/",
        // IPv6 NAT64 well-known prefix (64:ff9b::/96)
        "http://[64:ff9b::169.254.169.254]/",
        "http://[64:ff9b::127.0.0.1]/",
        "http://[64:ff9b::10.0.0.1]/",
        // IPv6 IPv4-translated (::ffff:0:0:0/96)
        "http://[::ffff:0:169.254.169.254]/",
        "http://[::ffff:0:127.0.0.1]/",
        "http://[::ffff:0:192.168.1.1]/",
        // IPv6 6to4 (2002::/16) embedding 169.254.169.254, 127.0.0.1, 10.0.0.1
        "http://[2002:a9fe:a9fe::1]/",
        "http://[2002:7f00:0001::1]/",
        "http://[2002:0a00:0001::1]/",
        // Loopback & internal hostnames (including trailing FQDN dot)
        "http://localhost/",
        "http://localhost./",
        "http://api.localhost/",
        "http://api.localhost./",
        "http://service.internal/",
        "http://service.internal./",
        "http://localhost.localdomain/",
        "http://ip6-localhost/",
        "http://router/",
        "http://printer.local/",
        "http://nas.home.arpa./",
    ];

    for bad in blocked_by_default {
        let err = oms_tool_browser::validate_navigation_url(bad, false)
            .expect_err(&format!("`{bad}` MUST be blocked by default SSRF policy"));
        assert!(
            matches!(err, BrowserError::SsrfBlocked { .. }),
            "expected SsrfBlocked for `{bad}`, got {err:?}"
        );
    }

    // Explicit `allow_loopback: true` permits loopback targets (`127.0.0.1`, `[::1]`, `localhost`)
    // while STILL rejecting cloud metadata, RFC1918 private, CGNAT, and `.internal`!
    let loopback_policy = BrowserSecurityPolicy::new()
        .with_allow_loopback(true)
        .with_allowed_origin("http://127.0.0.1:8080")
        .expect("127.0.0.1 allowed when allow_loopback=true")
        .with_allowed_origin("http://[::1]:8080")
        .expect("::1 allowed when allow_loopback=true")
        .with_allowed_origin("http://localhost:8080")
        .expect("localhost allowed when allow_loopback=true");
    assert!(
        loopback_policy
            .authorize_initial_navigation("http://[::1]:8080/test", &[])
            .is_ok()
    );
    assert!(matches!(
        loopback_policy.authorize_initial_navigation("http://10.0.0.1/", &[]),
        Err(BrowserError::SsrfBlocked { .. })
    ));
    assert!(matches!(
        loopback_policy.authorize_initial_navigation("http://169.254.169.254/", &[]),
        Err(BrowserError::SsrfBlocked { .. })
    ));
    assert!(matches!(
        loopback_policy.authorize_initial_navigation("http://svc.internal/", &[]),
        Err(BrowserError::SsrfBlocked { .. })
    ));

    // Explicit `allow_private_networks: true` permits RFC1918 / ULA / `.internal`,
    // while STILL unconditionally blocking IMDS (`169.254.169.254`, `fd00:ec2::254`), CGNAT, and loopback!
    let priv_policy = BrowserSecurityPolicy::new()
        .with_allow_private_networks(true)
        .with_allowed_origin("http://10.0.0.5:8080")
        .expect("RFC1918 allowed when allow_private_networks=true");
    assert!(
        priv_policy
            .authorize_initial_navigation("http://10.0.0.5:8080/health", &[])
            .is_ok()
    );
    assert!(matches!(
        priv_policy.authorize_initial_navigation("http://[fd00:ec2::254]/", &[]),
        Err(BrowserError::SsrfBlocked { .. })
    ));
    assert!(matches!(
        priv_policy.authorize_initial_navigation("http://127.0.0.1/", &[]),
        Err(BrowserError::SsrfBlocked { .. })
    ));
    assert!(matches!(
        priv_policy.authorize_initial_navigation("http://100.64.0.1/", &[]),
        Err(BrowserError::SsrfBlocked { .. })
    ));
}

#[test]
fn attenuated_non_empty_caps_never_fallback_and_http_to_data_redirect_denied() {
    // 1. Static policy has `https://allowed.example.com`, but invocation passes a NON-EMPTY
    // attenuated capability slice WITHOUT any `NetworkConnect` grant (only `browser-navigate`).
    // It MUST NOT fall back to `self.allowed_origins`!
    let policy = BrowserSecurityPolicy::new()
        .with_allowed_origin("https://allowed.example.com")
        .expect("valid origin")
        .with_allow_data_urls(true);

    let attenuated_no_network = vec![process_cap(BROWSER_NAV_CAPABILITY_HANDLE)];
    let err = policy
        .authorize_initial_navigation("https://allowed.example.com/secret", &attenuated_no_network)
        .expect_err("non-empty attenuated grants without NetworkConnect MUST NOT fall back to static allowed_origins");
    assert!(
        matches!(err, BrowserError::OriginNotGranted { .. }),
        "expected OriginNotGranted, got {err:?}"
    );

    // Empty `granted_caps` still falls back to static `allowed_origins` for direct library callers.
    policy
        .authorize_initial_navigation("https://allowed.example.com/secret", &[])
        .expect("empty granted_caps uses static allowed_origins");

    // 2. Even when `allow_data_urls == true`, transitioning from an `http(s)` origin to `data:`
    // MUST be rejected under both `DenyAll` and `SameOriginOnly`!
    let init_origin = oms_tool_browser::NormalizedOrigin::parse("https://allowed.example.com")
        .expect("parse origin");
    for redir_policy in [RedirectPolicy::DenyAll, RedirectPolicy::SameOriginOnly] {
        let redir_err = policy
            .reauthorize_frame_navigated(
                Some(&init_origin),
                &redir_policy,
                "data:text/html,<script>alert(1)</script>",
                &[],
            )
            .expect_err("http(s) -> data: redirect MUST be rejected fail-closed");
        assert!(
            matches!(redir_err, BrowserError::RedirectOriginDenied { .. }),
            "expected RedirectOriginDenied for {redir_policy:?}, got {redir_err:?}"
        );
    }

    // Starting directly from an approved `data:` URL (`initial_origin == None`) still works.
    policy
        .reauthorize_frame_navigated(None, &RedirectPolicy::DenyAll, "data:text/plain,hello", &[])
        .expect("data: initial document remains allowed when allow_data_urls=true");
}

#[tokio::test]
async fn cdp_broadcast_lagged_fails_closed_and_closes_target() {
    // Dedicated mock CDP server that floods >512 main-frame navigations BEFORE replying to
    // `Page.navigate`, deterministically triggering `broadcast::error::RecvError::Lagged(_)` on the
    // client! Other events do not count, however many there are.
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind lag mock listener");
    let addr = listener.local_addr().expect("local_addr");
    let ws_url = format!("ws://127.0.0.1:{}/devtools/browser/lag", addr.port());
    let closed_targets: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let closed_bg = Arc::clone(&closed_targets);

    let server_task = tokio::spawn(async move {
        let Ok((tcp, _)) = listener.accept().await else {
            return;
        };
        let Ok(ws) = tokio_tungstenite::accept_async(tcp).await else {
            return;
        };
        let (mut sink, mut stream) = ws.split();
        while let Some(Ok(msg)) = stream.next().await {
            let txt = match msg {
                Message::Text(text) => text.to_string(),
                Message::Close(_) => break,
                _ => continue,
            };
            let Ok(req) = serde_json::from_str::<Value>(&txt) else {
                continue;
            };
            let id = req.get("id").and_then(Value::as_u64).unwrap_or(0);
            let method = req.get("method").and_then(Value::as_str).unwrap_or("");
            let session_id = req
                .get("sessionId")
                .and_then(Value::as_str)
                .map(str::to_owned);

            let result = match method {
                "Target.createTarget" => json!({ "targetId": "target-lag-1" }),
                "Target.attachToTarget" => json!({ "sessionId": "sess-lag-1" }),
                "Target.closeTarget" => {
                    if let Some(tid) = req.pointer("/params/targetId").and_then(Value::as_str) {
                        closed_bg.lock().unwrap().push(tid.to_owned());
                    }
                    json!({ "success": true })
                }
                "Page.navigate" => {
                    // Flood 600 events BEFORE sending the Page.navigate response so the 512-slot
                    // broadcast receiver deterministically overflows and lags!
                    for i in 0..600u32 {
                        let url = format!("https://trusted.example.com/flood/{i}");
                        let mut ev = json!({
                            "method": "Page.frameNavigated",
                            "params": { "frame": { "id": "frame-lag", "url": url } }
                        });
                        if let Some(sid) = &session_id {
                            ev["sessionId"] = Value::String(sid.clone());
                        }
                        if sink
                            .send(Message::Text(ev.to_string().into()))
                            .await
                            .is_err()
                        {
                            return;
                        }
                    }
                    json!({ "frameId": "frame-lag" })
                }
                _ => json!({}),
            };
            let mut resp = json!({ "id": id, "result": result });
            if let Some(sid) = &session_id {
                resp["sessionId"] = Value::String(sid.clone());
            }
            if sink
                .send(Message::Text(resp.to_string().into()))
                .await
                .is_err()
            {
                break;
            }
        }
    });

    let policy = BrowserSecurityPolicy::new()
        .with_allowed_origin("https://trusted.example.com")
        .expect("valid origin");
    let mut supervisor =
        BrowserSupervisor::new(BrowserToolConfig::new(&ws_url).with_policy(policy));

    let opened = supervisor
        .open_tab(Some("lagtab"), None, None, None, &[])
        .await
        .expect("open blank tab");

    let err = supervisor
        .navigate_tab(Some("lagtab"), "https://trusted.example.com/flood", &[])
        .await
        .expect_err("broadcast RecvError::Lagged MUST fail closed");
    assert!(
        matches!(err, BrowserError::RedirectOriginDenied { .. }),
        "expected RedirectOriginDenied on lagged CDP event stream, got {err:?}"
    );
    assert!(
        closed_targets.lock().unwrap().contains(&opened.target_id),
        "target MUST be closed on lagged CDP event stream"
    );

    server_task.abort();
}
