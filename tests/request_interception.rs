//! Requests of a page are checked against the origin policy before the browser sends them
//! (RFC-0001 §4.3, `B5`).

#![forbid(unsafe_code)]

use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
    time::Duration,
};

use futures_util::{SinkExt, StreamExt};
use oms_contracts::{
    BranchId, CapabilitySpec, LogicalCallId, NetworkProtocol, RedirectPolicy, SessionId,
    ToolInvocation, ToolOutput, TurnId,
};
use oms_sdk::{
    CancelSignal, DenyAllHostCapProxy, ProgressReporter, SdkError, Tool, ToolExecutionContext,
};
use oms_tool_browser::{
    AriaSnapshotOptions, BROWSER_TOOL_ID, BrowserError, BrowserSecurityPolicy, BrowserSupervisor,
    BrowserTool, BrowserToolConfig, GrantRule, NormalizedOrigin, SubresourceRule,
};
use serde_json::{Value, json};
use tokio::{net::TcpListener, sync::watch, task::JoinHandle};
use tokio_tungstenite::tungstenite::Message;

const HOME: &str = "https://portal.example.com/home";
const START: &str = "https://portal.example.com/start";
const SCRIPT: &str = "https://portal.example.com/app.js";
const DOCS: &str = "https://docs.example.com/guide";
const CDN: &str = "https://cdn.example.net/lib.js";
const EVIL: &str = "https://evil.example.net/form";
const METADATA: &str = "http://169.254.169.254/latest/meta-data";

const TAB_SESSION: &str = "tab-session";
const WINDOW_SESSION: &str = "window-session";

/// What a click on the page does.
#[derive(Debug, Clone, Copy)]
enum Click {
    Goto(&'static str),
    OpenWindow(&'static str),
}

/// Behavior of the test browser and of the pages it loads.
#[derive(Debug, Clone, Default)]
struct Script {
    /// Server redirects, from one URL to another.
    redirects: Vec<(&'static str, &'static str)>,
    /// Requested by every page after it loaded.
    subresources: Vec<&'static str>,
    on_click: Option<Click>,
    /// The session that refuses to hold back requests.
    not_interceptable: Option<&'static str>,
    /// Leave out `redirectedRequestId`, as older browsers do.
    old_browser: bool,
}

/// What reached the network, and what did not.
#[derive(Debug, Clone, Default)]
struct Log {
    sent: Vec<String>,
    refused: Vec<String>,
    closed: Vec<String>,
}

#[derive(Debug, Clone, Copy)]
enum Purpose {
    /// The page of the tab, with the id of the `Page.navigate` command that waits for it.
    Page(Option<u64>),
    WindowPage,
    Subresource,
}

#[derive(Debug, Clone)]
struct Request {
    purpose: Purpose,
    url: String,
    /// The same for all redirects of a request.
    network_id: String,
    redirected_from: Option<String>,
}

/// One CDP connection of the test browser.
struct Connection {
    script: Script,
    log: watch::Sender<Log>,
    intercepted: HashSet<String>,
    paused: HashMap<String, Request>,
    main_frame: Value,
    last_id: u64,
    outgoing: Vec<Value>,
}

impl Connection {
    fn event(&mut self, session: &str, method: &str, params: &Value) {
        self.outgoing
            .push(json!({ "method": method, "sessionId": session, "params": params }));
    }

    fn reply(&mut self, id: u64, result: &Value) {
        self.outgoing.push(json!({ "id": id, "result": result }));
    }

    fn new_request(&mut self, purpose: Purpose, url: &str) {
        self.last_id += 1;
        self.start(Request {
            purpose,
            url: url.to_owned(),
            network_id: format!("network-{}", self.last_id),
            redirected_from: None,
        });
    }

    /// Hold the request back if the client asked for that, and send it otherwise.
    fn start(&mut self, request: Request) {
        let (session, frame, kind) = match request.purpose {
            Purpose::Page(_) => (TAB_SESSION, "main-frame", "Document"),
            Purpose::WindowPage => (WINDOW_SESSION, "window", "Document"),
            Purpose::Subresource => (TAB_SESSION, "main-frame", "Script"),
        };
        if !self.intercepted.contains(session) {
            self.send(&request);
            return;
        }
        self.last_id += 1;
        let request_id = format!("paused-{}", self.last_id);
        let mut params = json!({
            "requestId": request_id,
            "request": { "url": request.url, "method": "GET" },
            "frameId": frame,
            "resourceType": kind,
            "networkId": request.network_id,
        });
        if let Some(previous) = &request.redirected_from {
            if !self.script.old_browser {
                params["redirectedRequestId"] = json!(previous);
            }
        }
        self.event(session, "Fetch.requestPaused", &params);
        self.paused.insert(request_id, request);
    }

    fn send(&mut self, request: &Request) {
        self.log
            .send_modify(|log| log.sent.push(request.url.clone()));
        let target = self
            .script
            .redirects
            .iter()
            .find(|(from, _)| *from == request.url)
            .map(|(_, to)| (*to).to_owned());
        if let Some(url) = target {
            self.start(Request {
                url,
                redirected_from: Some("previous".to_owned()),
                ..request.clone()
            });
            return;
        }
        if let Purpose::Page(command) = request.purpose {
            self.main_frame = json!({ "id": "main-frame", "url": request.url });
            let params = json!({ "frame": self.main_frame });
            self.event(TAB_SESSION, "Page.frameNavigated", &params);
            if let Some(id) = command {
                self.reply(id, &json!({ "frameId": "main-frame" }));
            }
            self.event(TAB_SESSION, "Page.loadEventFired", &json!({}));
            for url in self.script.subresources.clone() {
                self.new_request(Purpose::Subresource, url);
            }
        }
    }

    fn refuse(&mut self, request: &Request) {
        self.log
            .send_modify(|log| log.refused.push(request.url.clone()));
        if let Purpose::Page(command) = request.purpose {
            self.main_frame = json!({
                "id": "main-frame",
                "url": "chrome-error://chromewebdata/",
                "unreachableUrl": request.url,
            });
            if let Some(id) = command {
                self.reply(
                    id,
                    &json!({ "frameId": "main-frame", "errorText": "net::ERR_BLOCKED_BY_CLIENT" }),
                );
            }
        }
    }

    fn handle(&mut self, command: &Value) {
        let id = command["id"].as_u64().expect("command id");
        let session = command["sessionId"].as_str().unwrap_or_default();
        let params = &command["params"];
        let paused = params["requestId"]
            .as_str()
            .and_then(|request_id| self.paused.remove(request_id));
        match command["method"].as_str().expect("method") {
            "Target.createTarget" => self.reply(id, &json!({ "targetId": "tab" })),
            "Target.attachToTarget" => self.reply(id, &json!({ "sessionId": TAB_SESSION })),
            "Target.closeTarget" => {
                let target = params["targetId"].as_str().expect("target id").to_owned();
                self.log.send_modify(|log| log.closed.push(target));
                self.reply(id, &json!({ "success": true }));
            }
            "Page.getFrameTree" => {
                let tree = json!({ "frameTree": { "frame": self.main_frame } });
                self.reply(id, &tree);
            }
            "Page.navigate" => {
                let url = params["url"].as_str().expect("url").to_owned();
                self.new_request(Purpose::Page(Some(id)), &url);
            }
            "Fetch.enable" if self.script.not_interceptable == Some(session) => {
                self.outgoing.push(json!({
                    "id": id,
                    "error": { "code": -32601, "message": "'Fetch.enable' wasn't found" },
                }));
            }
            "Fetch.enable" => {
                self.intercepted.insert(session.to_owned());
                self.reply(id, &json!({}));
            }
            "Fetch.continueRequest" => self.send(&paused.expect("a paused request")),
            "Fetch.failRequest" => self.refuse(&paused.expect("a paused request")),
            "Accessibility.getFullAXTree" => self.reply(
                id,
                &json!({ "nodes": [{
                    "nodeId": "1",
                    "ignored": false,
                    "role": { "type": "role", "value": "RootWebArea" },
                    "name": { "type": "computedString", "value": "Test page" },
                    "childIds": [],
                }] }),
            ),
            "Input.dispatchMouseEvent" => {
                self.reply(id, &json!({}));
                if params["type"] != "mousePressed" {
                    return;
                }
                match self.script.on_click {
                    Some(Click::Goto(url)) => self.new_request(Purpose::Page(None), url),
                    Some(Click::OpenWindow(_)) => self.event(
                        TAB_SESSION,
                        "Target.attachedToTarget",
                        &json!({
                            "sessionId": WINDOW_SESSION,
                            "targetInfo": { "targetId": "window", "type": "page", "url": "" },
                            "waitingForDebugger": true,
                        }),
                    ),
                    None => {}
                }
            }
            "Runtime.runIfWaitingForDebugger" => {
                if let Some(Click::OpenWindow(url)) = self.script.on_click {
                    self.new_request(Purpose::WindowPage, url);
                }
            }
            _ => self.reply(id, &json!({})),
        }
    }
}

struct TestBrowser {
    ws_url: String,
    log: watch::Receiver<Log>,
    task: JoinHandle<()>,
}

impl TestBrowser {
    /// Start a browser that accepts one connection.
    async fn start(script: Script) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let ws_url = format!("ws://{}", listener.local_addr().expect("local address"));
        let (log_tx, log) = watch::channel(Log::default());
        let task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.expect("accept");
            let mut ws = tokio_tungstenite::accept_async(tcp)
                .await
                .expect("WebSocket handshake");
            let mut connection = Connection {
                script,
                log: log_tx,
                intercepted: HashSet::new(),
                paused: HashMap::new(),
                main_frame: json!({ "id": "main-frame", "url": "about:blank" }),
                last_id: 0,
                outgoing: Vec::new(),
            };
            while let Some(Ok(message)) = ws.next().await {
                let Message::Text(text) = message else {
                    continue;
                };
                connection.handle(&serde_json::from_str(&text).expect("JSON command"));
                for message in connection.outgoing.drain(..) {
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
        Self { ws_url, log, task }
    }

    /// A supervisor whose policy grants the portal and the docs, and allows only redirects within
    /// the same origin.
    fn supervisor(&self, rule: SubresourceRule) -> BrowserSupervisor {
        let policy = BrowserSecurityPolicy::new()
            .with_allowed_origin("https://portal.example.com")
            .expect("valid origin")
            .with_allowed_origin("https://docs.example.com")
            .expect("valid origin")
            .with_subresource_rule(rule);
        BrowserSupervisor::new(BrowserToolConfig::new(&self.ws_url).with_policy(policy))
    }

    /// Wait until the log shows what `condition` asks for.
    async fn wait_for(&mut self, condition: impl FnMut(&Log) -> bool) -> Log {
        tokio::time::timeout(Duration::from_secs(10), self.log.wait_for(condition))
            .await
            .expect("the browser must get there")
            .expect("the browser is running")
            .clone()
    }
}

impl Drop for TestBrowser {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Run a call the way the runtime does: with exactly the capabilities it asks for.
async fn call(tool: &BrowserTool, args: Value) -> Result<ToolOutput, SdkError> {
    let granted_capabilities = tool.invocation_capabilities(&args)?;
    tool.execute(
        ToolInvocation {
            logical_call_id: LogicalCallId::new(1),
            tool_id: BROWSER_TOOL_ID.to_owned(),
            arguments_json: args,
            session_id: SessionId::initial(),
            branch_id: BranchId::initial(),
            turn_id: TurnId::initial(),
            binding: None,
            granted_capabilities,
        },
        ToolExecutionContext {
            host_caps: Arc::new(DenyAllHostCapProxy::new("unused in browser test")),
            progress: ProgressReporter::noop(LogicalCallId::new(1)),
            cancel: CancelSignal::never(),
            earlier_settled: oms_sdk::EarlierSettled::default(),
        },
    )
    .await
}

fn web_origins(tool: &BrowserTool, args: &Value) -> Vec<String> {
    tool.invocation_capabilities(args)
        .expect("capabilities")
        .into_iter()
        .filter_map(|capability| match capability {
            CapabilitySpec::NetworkConnect {
                origin,
                protocol: NetworkProtocol::Http | NetworkProtocol::Https,
                ..
            } => Some(origin),
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn a_call_asks_for_the_origin_it_opens_or_reads() {
    let browser = TestBrowser::start(Script {
        subresources: vec![SCRIPT, CDN],
        ..Script::default()
    })
    .await;
    let policy = BrowserSecurityPolicy::new()
        .with_allowed_origin("https://docs.example.com")
        .expect("valid origin");
    let tool = BrowserTool::new(BrowserToolConfig::new(&browser.ws_url).with_policy(policy));

    let open = json!({ "action": "open", "url": HOME });
    let expected = ["https://portal.example.com", "https://docs.example.com"];
    assert_eq!(web_origins(&tool, &open), expected);
    let error = tool
        .invocation_capabilities(&json!({ "action": "navigate", "url": METADATA }))
        .expect_err("refused before anyone is asked");
    assert!(matches!(&error, SdkError::CapabilityDenied(_)), "{error}");

    let snapshot = json!({ "action": "snapshot" });
    assert!(
        tool.invocation_capabilities(&snapshot).is_err(),
        "no tab yet"
    );
    call(&tool, open).await.expect("open");
    assert_eq!(web_origins(&tool, &snapshot), expected);
    call(&tool, snapshot).await.expect("snapshot");
    assert_eq!(
        web_origins(&tool, &json!({ "action": "tabs" })),
        Vec::<String>::new()
    );
}

#[tokio::test]
async fn only_allowed_origins_are_opened_when_the_origins_are_limited() {
    let browser = TestBrowser::start(Script::default()).await;
    let policy = BrowserSecurityPolicy::new()
        .with_allowed_origin("https://portal.example.com")
        .expect("valid origin")
        .with_grant_rule(GrantRule::AllowedOrigins);
    let tool =
        BrowserTool::new(BrowserToolConfig::new(&browser.ws_url).with_policy(policy.clone()));
    call(&tool, json!({ "action": "open", "url": HOME }))
        .await
        .expect("an allowed origin");
    let error = call(&tool, json!({ "action": "navigate", "url": DOCS }))
        .await
        .expect_err("another origin");
    assert!(matches!(&error, SdkError::CapabilityDenied(_)), "{error}");

    // A grant from elsewhere does not get around the list.
    let grant = CapabilitySpec::NetworkConnect {
        origin: "https://docs.example.com".to_owned(),
        protocol: NetworkProtocol::Https,
        redirect_policy: RedirectPolicy::SameOriginOnly,
    };
    assert!(policy.authorize_initial_navigation(DOCS, &[grant]).is_err());
}

#[test]
fn calls_on_one_tab_share_a_lock_and_others_do_not() {
    let tool = BrowserTool::new(BrowserToolConfig::default());
    let footprint = |args: Value| tool.invocation_footprint(&args).expect("footprint");
    let main = footprint(json!({ "action": "click", "ref": "e1" }));
    let main_by_name = footprint(json!({ "action": "snapshot", "name": "main" }));
    let other = footprint(json!({ "action": "snapshot", "name": "other" }));
    assert_eq!(main.exclusive_lock_keys, main_by_name.exclusive_lock_keys);
    assert_ne!(main.exclusive_lock_keys, other.exclusive_lock_keys);

    let all = footprint(json!({ "action": "close", "all": true }));
    assert_eq!(all.write_resources, main.read_resources);
}

#[tokio::test]
async fn a_connection_lost_during_a_command_leaves_the_outcome_unknown() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let ws_url = format!("ws://{}", listener.local_addr().expect("local address"));
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let mut ws = tokio_tungstenite::accept_async(tcp)
            .await
            .expect("WebSocket handshake");
        ws.next().await.expect("a command").expect("readable");
        // The listener is dropped too, so the browser cannot be reached again.
    });
    let tool = BrowserTool::new(BrowserToolConfig::new(&ws_url));
    let open = json!({ "action": "open" });
    let lost = call(&tool, open.clone()).await.expect_err("lost");
    assert!(matches!(&lost, SdkError::ConnectionLost(_)), "{lost}");
    server.await.expect("server");

    let unreachable = call(&tool, open).await.expect_err("nothing was sent");
    assert!(
        matches!(&unreachable, SdkError::Internal(_)),
        "{unreachable}"
    );
}

#[tokio::test]
async fn denied_redirect_is_never_sent() {
    // The docs origin is granted, but the redirect policy of the portal does not lead there.
    for target in [EVIL, METADATA, DOCS] {
        for old_browser in [false, true] {
            let mut browser = TestBrowser::start(Script {
                redirects: vec![(START, target)],
                old_browser,
                ..Script::default()
            })
            .await;
            let mut supervisor = browser.supervisor(SubresourceRule::GrantedOrigins);

            let error = supervisor
                .open_tab(Some("main"), Some(START), None, None, &[])
                .await
                .expect_err("the redirect must be denied");
            assert!(
                matches!(&error, BrowserError::RedirectOriginDenied { to_url, .. } if to_url == target),
                "{target}: got {error:?}"
            );
            let log = browser.wait_for(|log| !log.closed.is_empty()).await;
            assert_eq!(log.sent, [START]);
            assert_eq!(log.refused, [target]);
            assert_eq!(log.closed, ["tab"]);
        }
    }
}

#[tokio::test]
async fn page_with_granted_redirect_and_subresource_loads() {
    let mut browser = TestBrowser::start(Script {
        redirects: vec![(START, HOME)],
        subresources: vec![SCRIPT, DOCS],
        ..Script::default()
    })
    .await;
    let mut supervisor = browser.supervisor(SubresourceRule::GrantedOrigins);

    let tab = supervisor
        .open_tab(Some("main"), Some(START), None, None, &[])
        .await
        .expect("the page must load");
    assert_eq!(tab.url, HOME);
    let log = browser.wait_for(|log| log.sent.len() == 4).await;
    assert_eq!(log.sent, [START, HOME, SCRIPT, DOCS]);
    supervisor
        .snapshot_tab(Some("main"), AriaSnapshotOptions::default(), &[])
        .await
        .expect("the page can be read");
}

#[tokio::test]
async fn subresources_follow_the_configured_rule() {
    const MOVED: &str = "https://portal.example.com/moved.js";
    for (rule, sent, refused) in [
        (
            SubresourceRule::GrantedOrigins,
            vec![HOME, SCRIPT, MOVED],
            vec![CDN, METADATA, CDN],
        ),
        (
            SubresourceRule::PublicOrigins,
            vec![HOME, SCRIPT, CDN, MOVED, CDN],
            vec![METADATA],
        ),
    ] {
        let mut browser = TestBrowser::start(Script {
            // Each redirect of a subresource is checked too.
            redirects: vec![(MOVED, CDN)],
            subresources: vec![SCRIPT, CDN, METADATA, MOVED],
            ..Script::default()
        })
        .await;
        let mut supervisor = browser.supervisor(rule);
        supervisor
            .open_tab(Some("main"), Some(HOME), None, None, &[])
            .await
            .expect("a refused subresource must not stop the page");

        let expected = sent.len() + refused.len();
        let log = browser
            .wait_for(|log| log.sent.len() + log.refused.len() == expected)
            .await;
        assert_eq!(log.sent, sent, "{rule:?}");
        assert_eq!(log.refused, refused, "{rule:?}");
        supervisor
            .snapshot_tab(Some("main"), AriaSnapshotOptions::default(), &[])
            .await
            .expect("the page stays readable");
    }
}

#[tokio::test]
async fn link_is_followed_only_to_a_granted_origin() {
    for (target, allowed) in [(DOCS, true), (EVIL, false)] {
        let mut browser = TestBrowser::start(Script {
            on_click: Some(Click::Goto(target)),
            ..Script::default()
        })
        .await;
        let mut supervisor = browser.supervisor(SubresourceRule::GrantedOrigins);
        supervisor
            .open_tab(Some("main"), Some(HOME), None, None, &[])
            .await
            .expect("open");
        supervisor
            .click(Some("main"), None, Some((1.0, 1.0)), &[])
            .await
            .expect("click");
        let log = browser
            .wait_for(|log| log.sent.len() + log.refused.len() == 2)
            .await;
        assert_eq!(log.sent.contains(&target.to_owned()), allowed, "{log:?}");

        let read = supervisor
            .snapshot_tab(Some("main"), AriaSnapshotOptions::default(), &[])
            .await;
        if allowed {
            read.expect("a granted page can be read");
        } else {
            let error = read.expect_err("the page tried to leave its origin");
            assert!(
                matches!(&error, BrowserError::RedirectOriginDenied { to_url, .. } if to_url == target),
                "got {error:?}"
            );
            browser.wait_for(|log| log.closed == ["tab"]).await;
        }
    }
}

#[tokio::test]
async fn window_opened_by_a_page_is_checked_and_closed_with_the_tab() {
    let mut browser = TestBrowser::start(Script {
        on_click: Some(Click::OpenWindow(EVIL)),
        ..Script::default()
    })
    .await;
    let mut supervisor = browser.supervisor(SubresourceRule::GrantedOrigins);
    supervisor
        .open_tab(Some("main"), Some(HOME), None, None, &[])
        .await
        .expect("open");
    supervisor
        .click(Some("main"), None, Some((1.0, 1.0)), &[])
        .await
        .expect("click");
    let log = browser.wait_for(|log| log.refused == [EVIL]).await;
    assert_eq!(log.sent, [HOME]);

    supervisor
        .close_tab(Some("main"), false)
        .await
        .expect("close");
    browser
        .wait_for(|log| log.closed == ["window", "tab"])
        .await;
}

#[tokio::test]
async fn window_that_cannot_be_checked_never_starts() {
    let mut browser = TestBrowser::start(Script {
        on_click: Some(Click::OpenWindow(DOCS)),
        not_interceptable: Some(WINDOW_SESSION),
        ..Script::default()
    })
    .await;
    let mut supervisor = browser.supervisor(SubresourceRule::GrantedOrigins);
    supervisor
        .open_tab(Some("main"), Some(HOME), None, None, &[])
        .await
        .expect("open");
    supervisor
        .click(Some("main"), None, Some((1.0, 1.0)), &[])
        .await
        .expect("click");
    let log = browser.wait_for(|log| log.closed == ["window"]).await;
    assert_eq!(log.sent, [HOME]);
}

#[tokio::test]
async fn tab_is_not_opened_when_requests_cannot_be_held_back() {
    let mut browser = TestBrowser::start(Script {
        not_interceptable: Some(TAB_SESSION),
        ..Script::default()
    })
    .await;
    let mut supervisor = browser.supervisor(SubresourceRule::GrantedOrigins);
    let error = supervisor
        .open_tab(Some("main"), Some(HOME), None, None, &[])
        .await
        .expect_err("requests of the tab could not be checked");
    assert!(
        error.to_string().contains("cannot hold back requests"),
        "got {error}"
    );
    let log = browser.wait_for(|log| log.closed == ["tab"]).await;
    assert_eq!(log.sent, [] as [String; 0]);
}

#[test]
fn public_subresources_reject_ungranted_loopback_and_private_targets() {
    let example_origin = NormalizedOrigin::parse("https://example.com").expect("valid origin");
    let local_origin = NormalizedOrigin::parse("http://127.0.0.1:3000").expect("valid origin");
    let lan_origin = NormalizedOrigin::parse("http://10.0.0.5:8080").expect("valid origin");
    let example_only_caps = vec![CapabilitySpec::NetworkConnect {
        origin: "https://example.com".to_owned(),
        protocol: NetworkProtocol::Https,
        redirect_policy: RedirectPolicy::SameOriginOnly,
    }];

    // Loopback enabled for one explicit origin + PublicOrigins must NOT admit ungranted loopback.
    let loopback_policy = BrowserSecurityPolicy::new()
        .with_allow_loopback(true)
        .with_allowed_origin("http://127.0.0.1:3000")
        .expect("loopback origin allowed")
        .with_allowed_origin("https://example.com")
        .expect("public origin allowed")
        .with_subresource_rule(SubresourceRule::PublicOrigins);

    for ungranted_loopback in [
        "http://127.0.0.1:9222/json/list",
        "http://localhost:9222/json/list",
        "http://[::1]:9222/json/list",
        "http://api.localhost:8080/secret",
        "http://[::ffff:127.0.0.1]:9222/json/list",
    ] {
        for document_origin in [Some(&example_origin), Some(&local_origin), None] {
            let err = loopback_policy
                .authorize_subresource(ungranted_loopback, document_origin, &[])
                .expect_err("ungranted loopback subresource must be denied under PublicOrigins");
            assert!(
                matches!(err, BrowserError::OriginNotGranted { .. }),
                "{ungranted_loopback} (doc={document_origin:?}): expected OriginNotGranted, got {err:?}"
            );
        }
    }

    // Explicitly granted loopback, same-origin loopback, and public origins still succeed.
    loopback_policy
        .authorize_subresource("https://cdn.example.net/lib.js", Some(&example_origin), &[])
        .expect("public subresource allowed");
    loopback_policy
        .authorize_subresource("http://127.0.0.1:3000/app.js", Some(&local_origin), &[])
        .expect("same-origin loopback subresource allowed");
    loopback_policy
        .authorize_subresource("http://127.0.0.1:3000/api", Some(&example_origin), &[])
        .expect("statically granted loopback subresource allowed when caps empty");

    // Attenuated non-empty caps that exclude the loopback origin must deny it too.
    let attenuated_loopback_err = loopback_policy
        .authorize_subresource(
            "http://127.0.0.1:3000/api",
            Some(&example_origin),
            &example_only_caps,
        )
        .expect_err("attenuated caps without loopback grant must deny loopback subresource");
    assert!(
        matches!(
            attenuated_loopback_err,
            BrowserError::OriginNotGranted { .. }
        ),
        "expected OriginNotGranted, got {attenuated_loopback_err:?}"
    );
    loopback_policy
        .authorize_subresource(
            "https://cdn.example.net/lib.js",
            Some(&example_origin),
            &example_only_caps,
        )
        .expect("public subresource still allowed with attenuated caps");

    // Cloud metadata and disabled private networks remain SSRF-blocked.
    assert!(matches!(
        loopback_policy.authorize_subresource(METADATA, Some(&example_origin), &[]),
        Err(BrowserError::SsrfBlocked { .. })
    ));
    assert!(matches!(
        loopback_policy.authorize_subresource("http://10.0.0.1/admin", Some(&example_origin), &[]),
        Err(BrowserError::SsrfBlocked { .. })
    ));

    // Private networks enabled for one explicit origin + PublicOrigins must NOT admit ungranted LAN.
    let private_policy = BrowserSecurityPolicy::new()
        .with_allow_private_networks(true)
        .with_allowed_origin("http://10.0.0.5:8080")
        .expect("private origin allowed")
        .with_allowed_origin("https://example.com")
        .expect("public origin allowed")
        .with_subresource_rule(SubresourceRule::PublicOrigins);

    for ungranted_private in [
        "http://10.0.0.1/admin",
        "http://172.16.0.1/admin",
        "http://192.168.1.1/admin",
        "http://[fd12:3456::1]/admin",
        "http://secret.internal/api",
        "http://printer.local/status",
        "http://nas.home.arpa/share",
        "http://intranet/dashboard",
    ] {
        for document_origin in [Some(&example_origin), Some(&lan_origin), None] {
            let err = private_policy
                .authorize_subresource(ungranted_private, document_origin, &[])
                .expect_err(
                    "ungranted private-network subresource must be denied under PublicOrigins",
                );
            assert!(
                matches!(err, BrowserError::OriginNotGranted { .. }),
                "{ungranted_private} (doc={document_origin:?}): expected OriginNotGranted, got {err:?}"
            );
        }
    }

    private_policy
        .authorize_subresource("https://cdn.example.net/lib.js", Some(&lan_origin), &[])
        .expect("public subresource allowed from private document");
    private_policy
        .authorize_subresource("http://10.0.0.5:8080/app.js", Some(&lan_origin), &[])
        .expect("same-origin private subresource allowed");
    private_policy
        .authorize_subresource("http://10.0.0.5:8080/api", Some(&example_origin), &[])
        .expect("statically granted private subresource allowed when caps empty");

    let attenuated_private_err = private_policy
        .authorize_subresource(
            "http://10.0.0.5:8080/api",
            Some(&example_origin),
            &example_only_caps,
        )
        .expect_err("attenuated caps without private grant must deny private subresource");
    assert!(
        matches!(
            attenuated_private_err,
            BrowserError::OriginNotGranted { .. }
        ),
        "expected OriginNotGranted, got {attenuated_private_err:?}"
    );
    assert!(matches!(
        private_policy.authorize_subresource(METADATA, Some(&example_origin), &[]),
        Err(BrowserError::SsrfBlocked { .. })
    ));
    assert!(matches!(
        private_policy.authorize_subresource("http://[fd00:ec2::254]/", Some(&example_origin), &[]),
        Err(BrowserError::SsrfBlocked { .. })
    ));
    assert!(matches!(
        private_policy.authorize_subresource(
            "http://127.0.0.1:9222/json/list",
            Some(&example_origin),
            &[]
        ),
        Err(BrowserError::SsrfBlocked { .. })
    ));
}

#[tokio::test]
async fn public_subresources_do_not_reach_ungranted_loopback_or_private_hosts() {
    const LOCAL_APP: &str = "http://127.0.0.1:3000/widget.js";
    const LOCAL_CDP: &str = "http://127.0.0.1:9222/json/list";
    const LOCAL_CDP_VERSION: &str = "http://127.0.0.1:9222/json/version";
    const GRANTED_LAN: &str = "http://10.0.0.5:8080/api.js";
    const UNGRANTED_LAN: &str = "http://10.0.0.1/admin";
    const REDIRECTING_CDN: &str = "https://cdn.example.net/redirect.js";

    let mut browser = TestBrowser::start(Script {
        redirects: vec![(REDIRECTING_CDN, LOCAL_CDP_VERSION)],
        subresources: vec![
            CDN,
            LOCAL_APP,
            LOCAL_CDP,
            GRANTED_LAN,
            UNGRANTED_LAN,
            REDIRECTING_CDN,
        ],
        ..Script::default()
    })
    .await;

    let policy = BrowserSecurityPolicy::new()
        .with_allow_loopback(true)
        .with_allow_private_networks(true)
        .with_allowed_origin("https://portal.example.com")
        .expect("valid origin")
        .with_allowed_origin("http://127.0.0.1:3000")
        .expect("valid loopback origin")
        .with_allowed_origin("http://10.0.0.5:8080")
        .expect("valid private origin")
        .with_subresource_rule(SubresourceRule::PublicOrigins);
    let mut supervisor =
        BrowserSupervisor::new(BrowserToolConfig::new(&browser.ws_url).with_policy(policy));

    supervisor
        .open_tab(Some("main"), Some(HOME), None, None, &[])
        .await
        .expect("page opens while ungranted local/private subresources are refused");

    let expected_sent = vec![HOME, CDN, LOCAL_APP, GRANTED_LAN, REDIRECTING_CDN];
    let expected_refused = vec![LOCAL_CDP, UNGRANTED_LAN, LOCAL_CDP_VERSION];
    let total = expected_sent.len() + expected_refused.len();
    let log = browser
        .wait_for(|log| log.sent.len() + log.refused.len() == total)
        .await;
    assert_eq!(log.sent, expected_sent);
    assert_eq!(log.refused, expected_refused);
}
