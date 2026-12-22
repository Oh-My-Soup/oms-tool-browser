//! The `browser` and `browser_evaluate` tools.

use std::{collections::BTreeMap, future::Future, sync::Arc};

use async_trait::async_trait;
use oms_contracts::{
    ApprovalSeverity, CapabilitySpec, ConflictFootprint, ContentBlock, MountMode, NetworkProtocol,
    RedirectPolicy, ResourceHandleId, SchedulingClass, SpeculationClass, ToolDescriptor,
    ToolInvocation, ToolOutput,
};
use oms_sdk::{CancelSignal, SdkError, Tool, ToolExecutionContext};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::Mutex;

use crate::{
    aria::{AriaRefTarget, AriaSnapshotOptions, CompiledAriaSnapshot, MAX_PAGE_TEXT_BYTES},
    browser::{
        config::{BrowserMode, BrowserToolConfig},
        supervisor::BrowserSupervisor,
        tab::normalize_tab_name,
        viewport::{
            BrowserViewport, COORDINATE_SAFE_VIEWPORT_HEIGHT, COORDINATE_SAFE_VIEWPORT_WIDTH,
            MAX_VIEWPORT_SCALE,
        },
    },
    policy::{
        BROWSER_EVAL_CAPABILITY_HANDLE, BROWSER_NAV_CAPABILITY_HANDLE, BrowserActionKind,
        NormalizedOrigin, classify_browser_action,
    },
};

/// Canonical tool identifier advertised by [`BrowserTool`].
pub const BROWSER_TOOL_ID: &str = "browser";

/// Dedicated high-privilege evaluation tool identifier advertised by [`BrowserEvaluateTool`].
pub const BROWSER_EVALUATE_TOOL_ID: &str = "browser_evaluate";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BrowserToolInput {
    action: BrowserActionKind,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    cdp_ws_url: Option<String>,
    #[serde(default)]
    viewport: Option<BrowserViewport>,
    #[serde(rename = "ref", default)]
    aria_ref: Option<String>,
    #[serde(default)]
    x: Option<f64>,
    #[serde(default)]
    y: Option<f64>,
    #[serde(default)]
    text: Option<String>,
    #[serde(default)]
    value: Option<String>,
    #[serde(default)]
    key: Option<String>,
    #[serde(default)]
    expression: Option<String>,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    format: Option<String>,
    #[serde(default)]
    mode: Option<BrowserMode>,
    #[serde(default)]
    all: Option<bool>,
    #[serde(default)]
    interactive_only: Option<bool>,
    #[serde(default)]
    compact: Option<bool>,
    #[serde(default)]
    max_depth: Option<usize>,
}

/// Primary OMS Slot 3 Browser Tool (`tool_id = "browser"`).
#[derive(Clone, Debug)]
pub struct BrowserTool {
    supervisor: Arc<Mutex<BrowserSupervisor>>,
    default_cdp_ws_url: String,
}

impl BrowserTool {
    /// Construct a [`BrowserTool`] owning a fresh instance-scoped [`BrowserSupervisor`].
    pub fn new(config: BrowserToolConfig) -> Self {
        let default_cdp_ws_url = config.cdp_ws_url.clone();
        Self {
            supervisor: Arc::new(Mutex::new(BrowserSupervisor::new(config))),
            default_cdp_ws_url,
        }
    }

    /// Construct a [`BrowserTool`] backed by a shared [`BrowserSupervisor`].
    pub fn from_supervisor(
        supervisor: Arc<Mutex<BrowserSupervisor>>,
        default_cdp_ws_url: impl Into<String>,
    ) -> Self {
        Self {
            supervisor,
            default_cdp_ws_url: default_cdp_ws_url.into(),
        }
    }

    /// Borrow the underlying instance-scoped [`BrowserSupervisor`].
    pub fn supervisor(&self) -> &Arc<Mutex<BrowserSupervisor>> {
        &self.supervisor
    }

    fn connection_capabilities(&self, cdp_ws_url: Option<&str>) -> Vec<CapabilitySpec> {
        #[expect(
            clippy::expect_used,
            reason = "the handle is a non-empty string constant that always validates"
        )]
        let nav_handle = ResourceHandleId::new(BROWSER_NAV_CAPABILITY_HANDLE)
            .expect("static capability handle valid");
        let cdp_origin = NormalizedOrigin::parse(cdp_ws_url.unwrap_or(&self.default_cdp_ws_url))
            .map_or_else(
                |_| "http://127.0.0.1:9222".to_owned(),
                |origin| format!("http://{}:{}", origin.host(), origin.port()),
            );
        vec![
            CapabilitySpec::NetworkConnect {
                origin: cdp_origin,
                protocol: NetworkProtocol::Tcp,
                redirect_policy: RedirectPolicy::SameOriginOnly,
            },
            CapabilitySpec::ProcessSpawn {
                allowed_program_handles: vec![nav_handle],
                allow_network: true,
            },
        ]
    }
}

fn parse_browser_input(arguments: &Value) -> Result<BrowserToolInput, SdkError> {
    BrowserToolInput::deserialize(arguments).map_err(|error| {
        SdkError::InvalidArgument(format!("invalid browser tool arguments: {error}"))
    })
}

/// The page that a call opens or uses.
#[derive(Clone, Copy)]
enum CallPage<'a> {
    Blank,
    Url(&'a str),
    ShownIn(Option<&'a str>),
}

/// Page origins that a call needs: the one of `page`, and those that the user has allowed for
/// every page. It does no I/O.
///
/// If another call holds the supervisor, only what the arguments say is known. The call is then
/// refused when it runs, because it lacks the origin of its tab.
fn page_capabilities(
    supervisor: &Mutex<BrowserSupervisor>,
    page: CallPage<'_>,
) -> Result<Vec<CapabilitySpec>, SdkError> {
    let Ok(supervisor) = supervisor.try_lock() else {
        let CallPage::Url(url) = page else {
            return Ok(Vec::new());
        };
        return Ok(origin_capability(&NormalizedOrigin::parse(url)?)
            .into_iter()
            .collect());
    };
    let policy = supervisor.policy();
    let named = match page {
        CallPage::Blank => None,
        CallPage::Url(url) => policy.page_origin(url)?,
        CallPage::ShownIn(tab) => supervisor.shown_origin(tab)?.cloned(),
    };
    if let Some(origin) = named
        .as_ref()
        .filter(|origin| !policy.may_be_granted(origin))
    {
        return Err(SdkError::CapabilityDenied(format!(
            "`{}` is not one of the allowed browser origins, and nobody is asked about this call",
            origin.as_str()
        )));
    }
    Ok(named
        .iter()
        .chain(
            policy
                .allowed_origins
                .iter()
                .filter(|allowed| named.as_ref() != Some(*allowed)),
        )
        .filter_map(origin_capability)
        .collect())
}

fn origin_capability(origin: &NormalizedOrigin) -> Option<CapabilitySpec> {
    let protocol = match origin.scheme() {
        "http" => NetworkProtocol::Http,
        "https" => NetworkProtocol::Https,
        _ => return None,
    };
    Some(CapabilitySpec::NetworkConnect {
        origin: origin.as_str().to_owned(),
        protocol,
        redirect_policy: RedirectPolicy::SameOriginOnly,
    })
}

/// The handles of a snapshot in the order of the page, up to a limit. The tab knows all of them.
fn reported_refs(snapshot: &CompiledAriaSnapshot) -> BTreeMap<&str, &AriaRefTarget> {
    let mut remaining = MAX_PAGE_TEXT_BYTES;
    (1..=snapshot.refs.len())
        .filter_map(|number| snapshot.refs.get_key_value(&format!("e{number}")))
        .take_while(|(_, target)| {
            // The names of the fields take up about 150 bytes.
            let size = target.name.len() + target.value.as_ref().map_or(0, String::len) + 150;
            let fits = size <= remaining;
            remaining = remaining.saturating_sub(size);
            fits
        })
        .map(|(handle, target)| (handle.as_str(), target))
        .collect()
}

/// Report the value of a script, up to a limit.
fn evaluation_output(mut details: Value) -> ToolOutput {
    let value = details.get("value").unwrap_or(&Value::Null).to_string();
    let kept = value.floor_char_boundary(MAX_PAGE_TEXT_BYTES);
    let mut text = format!(
        "Evaluated expression: {}",
        value.get(..kept).unwrap_or_default()
    );
    if kept < value.len() {
        let missing = value.len() - kept;
        text = format!("{text}\n[value cut: {missing} bytes left out]");
        if let Some(details) = details.as_object_mut() {
            details.insert("value".to_owned(), json!(value.get(..kept)));
            details.insert("truncated".to_owned(), json!(true));
        }
    }
    ToolOutput {
        content_blocks: vec![ContentBlock::Text { text }],
        details_json: details,
        is_error: false,
        artifacts: Vec::new(),
    }
}

/// Calls on one tab run one after the other. A call that touches all tabs waits for all others.
fn tab_footprint(tab: Option<&str>, all_tabs: bool) -> Option<ConflictFootprint> {
    let tabs = vec![ResourceHandleId::new("browser-tabs").ok()?];
    Some(if all_tabs {
        ConflictFootprint {
            write_resources: tabs,
            ..ConflictFootprint::default()
        }
    } else {
        ConflictFootprint {
            read_resources: tabs,
            exclusive_lock_keys: vec![format!("browser-tab:{}", normalize_tab_name(tab))],
            ..ConflictFootprint::default()
        }
    })
}

#[async_trait]
impl Tool for BrowserTool {
    fn descriptor(&self) -> ToolDescriptor {
        ToolDescriptor {
            tool_id: BROWSER_TOOL_ID.to_owned(),
            description: "Pure-Rust CDP browser automation with ARIA accessibility snapshots (`[ref=e1]`), coordinate-safe `1280x896` screenshots, SSRF + redirect origin fencing (`B5`), and explicit `BrowserEval` gating."
                .to_owned(),
            input_schema_json: json!({
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": [
                            "open", "navigate", "snapshot", "click", "type", "fill",
                            "press", "evaluate", "screenshot", "tabs", "mode", "close"
                        ]
                    },
                    "name": { "type": "string", "description": "Managed tab identifier (default 'main')." },
                    "url": { "type": "string", "description": "Target HTTP(S) URL for `open` or `navigate`." },
                    "cdp_ws_url": { "type": "string", "description": "Optional loopback CDP relay WebSocket URL." },
                    "viewport": {
                        "type": "object",
                        "properties": {
                            "width": { "type": "integer", "minimum": 1, "maximum": COORDINATE_SAFE_VIEWPORT_WIDTH },
                            "height": { "type": "integer", "minimum": 1, "maximum": COORDINATE_SAFE_VIEWPORT_HEIGHT },
                            "scale": { "type": "number", "exclusiveMinimum": 0, "maximum": MAX_VIEWPORT_SCALE },
                            "is_mobile": { "type": "boolean" }
                        },
                        "required": ["width", "height"]
                    },
                    "ref": { "type": "string", "description": "Deterministic ARIA element handle from `snapshot` (e.g. 'e1')." },
                    "x": { "type": "number", "description": "Viewport X coordinate for `click`." },
                    "y": { "type": "number", "description": "Viewport Y coordinate for `click`." },
                    "text": { "type": "string", "description": "Text payload for `type` or `fill`." },
                    "value": { "type": "string", "description": "Replacement field value for `fill`." },
                    "key": { "type": "string", "description": "Key name for `press` (e.g. 'Enter', 'Tab', 'Escape')." },
                    "expression": { "type": "string", "description": "JavaScript expression for `evaluate` (requires `browser-eval` capability)." },
                    "code": { "type": "string", "description": "Alias of `expression` for `evaluate`." },
                    "format": { "type": "string", "enum": ["png", "jpeg", "webp"] },
                    "mode": { "type": "string", "enum": ["headless", "visible"] },
                    "all": { "type": "boolean" },
                    "interactive_only": { "type": "boolean" },
                    "compact": { "type": "boolean" },
                    "max_depth": { "type": "integer", "minimum": 0 }
                },
                "required": ["action"]
            }),
            scheduling_class: SchedulingClass::Write,
            conflict_footprint: None,
            approval_severity: ApprovalSeverity::Medium,
            speculation_class: SpeculationClass::None,
            mount_mode: MountMode::TopLevel,
            required_capabilities: self.connection_capabilities(None),
        }
    }

    fn invocation_capabilities(&self, arguments: &Value) -> Result<Vec<CapabilitySpec>, SdkError> {
        let input = parse_browser_input(arguments)?;
        let mut capabilities = self.connection_capabilities(input.cdp_ws_url.as_deref());
        match input.action {
            BrowserActionKind::Tabs | BrowserActionKind::Mode | BrowserActionKind::Close => {}
            BrowserActionKind::Open | BrowserActionKind::Navigate => {
                // Without a URL, `open` shows an empty page and `navigate` is refused.
                let page = match input.url.as_deref().map(str::trim) {
                    None | Some("" | "about:blank") => CallPage::Blank,
                    Some(url) => CallPage::Url(url),
                };
                capabilities.extend(page_capabilities(&self.supervisor, page)?);
            }
            _ => capabilities.extend(page_capabilities(
                &self.supervisor,
                CallPage::ShownIn(input.name.as_deref()),
            )?),
        }
        Ok(capabilities)
    }

    fn invocation_footprint(&self, arguments: &Value) -> Option<ConflictFootprint> {
        let input = parse_browser_input(arguments).ok()?;
        let all_tabs = match input.action {
            BrowserActionKind::Tabs | BrowserActionKind::Mode => true,
            BrowserActionKind::Close => input.all.unwrap_or(false),
            _ => false,
        };
        tab_footprint(input.name.as_deref(), all_tabs)
    }

    async fn execute(
        &self,
        invocation: ToolInvocation,
        mut ctx: ToolExecutionContext,
    ) -> Result<ToolOutput, SdkError> {
        if ctx.cancel.is_cancelled() {
            return Err(SdkError::Cancelled(
                "browser tool invocation cancelled before execution".to_owned(),
            ));
        }

        let input = parse_browser_input(&invocation.arguments_json)?;

        let authority = classify_browser_action(input.action);
        ctx.progress
            .emit(
                format!(
                    "browser.{:?} (class={:?}, severity={:?})",
                    input.action, authority.scheduling_class, authority.approval_severity
                ),
                None,
                None,
            )
            .await?;

        until_cancelled(
            &mut ctx.cancel,
            self.run_action(&input, &invocation.granted_capabilities),
        )
        .await
    }
}

/// Run a call until it ends or is cancelled. Typing a long text or a script that never ends would
/// otherwise go on, and hold the browser, after the user gave up.
async fn until_cancelled(
    cancel: &mut CancelSignal,
    call: impl Future<Output = Result<ToolOutput, SdkError>>,
) -> Result<ToolOutput, SdkError> {
    tokio::select! {
        biased;
        () = cancel.cancelled() => Err(SdkError::Cancelled(
            "browser call cancelled while it was running".to_owned(),
        )),
        result = call => result,
    }
}

impl BrowserTool {
    async fn run_action(
        &self,
        input: &BrowserToolInput,
        granted: &[CapabilitySpec],
    ) -> Result<ToolOutput, SdkError> {
        let mut sup = self.supervisor.lock().await;
        match input.action {
            BrowserActionKind::Open => {
                let summary = sup
                    .open_tab(
                        input.name.as_deref(),
                        input.url.as_deref(),
                        input.viewport,
                        input.cdp_ws_url.as_deref(),
                        granted,
                    )
                    .await?;
                let text = format!(
                    "Opened tab `{}` (target={}, url={}, mode={}, viewport={}x{})",
                    summary.name,
                    summary.target_id,
                    summary.url,
                    summary.mode.as_str(),
                    summary.viewport.width,
                    summary.viewport.height
                );
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text { text }],
                    details_json: serde_json::to_value(&summary).unwrap_or(Value::Null),
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }

            BrowserActionKind::Navigate => {
                let url = input.url.as_deref().ok_or_else(|| {
                    SdkError::InvalidArgument("`navigate` requires a `url` string".to_owned())
                })?;
                let summary = sup
                    .navigate_tab(input.name.as_deref(), url, granted)
                    .await?;
                let text = format!("Navigated tab `{}` to {}", summary.name, summary.url);
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text { text }],
                    details_json: serde_json::to_value(&summary).unwrap_or(Value::Null),
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }

            BrowserActionKind::Snapshot => {
                let snap = sup
                    .snapshot_tab(
                        input.name.as_deref(),
                        AriaSnapshotOptions {
                            interactive_only: input.interactive_only.unwrap_or(false),
                            compact: input.compact.unwrap_or(false),
                            max_depth: input.max_depth,
                        },
                        granted,
                    )
                    .await?;
                let rendered = format!(
                    "## ARIA Snapshot\n```yaml\n{}\n```\n\n## Readable Summary\n{}",
                    snap.aria_tree, snap.readable_summary
                );
                let details = json!({
                    "aria_tree": snap.aria_tree,
                    "readable_summary": snap.readable_summary,
                    "refs": reported_refs(&snap),
                    "node_count": snap.node_count,
                    "interactive_count": snap.interactive_count,
                    "truncated": snap.is_truncated,
                });
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text { text: rendered }],
                    details_json: details,
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }

            BrowserActionKind::Click => {
                let coords = match (input.x, input.y) {
                    (Some(x), Some(y)) => Some((x, y)),
                    (None, None) => None,
                    _ => {
                        return Err(SdkError::InvalidArgument(
                            "`click` requires both `x` and `y` when clicking by coordinates"
                                .to_owned(),
                        ));
                    }
                };
                let res = sup
                    .click(
                        input.name.as_deref(),
                        input.aria_ref.as_deref(),
                        coords,
                        granted,
                    )
                    .await?;
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text {
                        text: format!("Clicked target on tab: {res}"),
                    }],
                    details_json: res,
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }

            BrowserActionKind::Type => {
                let text = input
                    .text
                    .as_deref()
                    .or(input.value.as_deref())
                    .ok_or_else(|| {
                        SdkError::InvalidArgument("`type` requires a `text` string".to_owned())
                    })?;
                let res = sup
                    .type_text(
                        input.name.as_deref(),
                        input.aria_ref.as_deref(),
                        text,
                        granted,
                    )
                    .await?;
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text {
                        text: format!("Typed {} chars", text.chars().count()),
                    }],
                    details_json: res,
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }

            BrowserActionKind::Fill => {
                let aria_ref = input.aria_ref.as_deref().ok_or_else(|| {
                    SdkError::InvalidArgument("`fill` requires a `ref` handle".to_owned())
                })?;
                let val = input
                    .value
                    .as_deref()
                    .or(input.text.as_deref())
                    .ok_or_else(|| {
                        SdkError::InvalidArgument("`fill` requires `value` or `text`".to_owned())
                    })?;
                let res = sup
                    .fill(input.name.as_deref(), aria_ref, val, granted)
                    .await?;
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text {
                        text: format!("Filled `{aria_ref}` with {} chars", val.chars().count()),
                    }],
                    details_json: res,
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }

            BrowserActionKind::Press => {
                let key = input.key.as_deref().ok_or_else(|| {
                    SdkError::InvalidArgument("`press` requires a `key` string".to_owned())
                })?;
                let res = sup
                    .press_key(
                        input.name.as_deref(),
                        input.aria_ref.as_deref(),
                        key,
                        granted,
                    )
                    .await?;
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text {
                        text: format!("Pressed key `{key}`"),
                    }],
                    details_json: res,
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }

            BrowserActionKind::Evaluate => {
                let expr = input
                    .expression
                    .as_deref()
                    .or(input.code.as_deref())
                    .unwrap_or("");
                // Note: `evaluate_js` enforces `BrowserEval` capability BEFORE checking non-empty expression!
                let res = sup
                    .evaluate_js(input.name.as_deref(), expr, granted)
                    .await?;
                Ok(evaluation_output(res))
            }

            BrowserActionKind::Screenshot => {
                let shot = sup
                    .capture_screenshot(input.name.as_deref(), input.format.as_deref(), granted)
                    .await?;
                let text = format!(
                    "Captured coordinate-safe screenshot on `{}` ({}x{}, {}, {} bytes, sha256={})",
                    shot.tab_name,
                    shot.width,
                    shot.height,
                    shot.media_type,
                    shot.byte_size,
                    shot.sha256_hex
                );
                let details = serde_json::to_value(&shot).unwrap_or(Value::Null);
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text { text }],
                    details_json: details,
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }

            BrowserActionKind::Tabs => {
                let (managed, targets) = sup.list_tabs().await?;
                let text = format!(
                    "Managed tabs: {} (CDP targets: {})",
                    managed.len(),
                    targets.len()
                );
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text { text }],
                    details_json: json!({
                        "mode": sup.mode(),
                        "managed_tabs": managed,
                        "cdp_targets": targets,
                    }),
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }

            BrowserActionKind::Mode => {
                let target_mode = input.mode.ok_or_else(|| {
                    SdkError::InvalidArgument(
                        "`mode` action requires `mode` ('headless' or 'visible')".to_owned(),
                    )
                })?;
                let outcome = sup.apply_mode_change(target_mode).await?;
                let mut text = format!(
                    "Browser mode: {} -> {} (dropped_tabs={})",
                    outcome.previous_mode.as_str(),
                    outcome.current_mode.as_str(),
                    outcome.dropped_tabs.len()
                );
                if !outcome.tabs_not_closed.is_empty() {
                    text.push_str("\nThese tabs may still be open, use `close` to retry: ");
                    text.push_str(&outcome.tabs_not_closed.join(", "));
                }
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text { text }],
                    details_json: serde_json::to_value(&outcome).unwrap_or(Value::Null),
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }

            BrowserActionKind::Close => {
                let closed = sup
                    .close_tab(input.name.as_deref(), input.all.unwrap_or(false))
                    .await?;
                let text = format!("Closed browser tab(s): {}", closed.join(", "));
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text { text }],
                    details_json: json!({ "closed_tabs": closed }),
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BrowserEvaluateInput {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    expression: Option<String>,
    #[serde(default)]
    code: Option<String>,
}

/// Dedicated `SchedulingClass::Exec` + `ApprovalSeverity::High` page evaluation tool
/// (`tool_id = "browser_evaluate"`), strictly gated behind `BROWSER_EVAL_CAPABILITY_HANDLE`.
#[derive(Clone, Debug)]
pub struct BrowserEvaluateTool {
    supervisor: Arc<Mutex<BrowserSupervisor>>,
}

impl BrowserEvaluateTool {
    pub fn new(supervisor: Arc<Mutex<BrowserSupervisor>>) -> Self {
        Self { supervisor }
    }
}

fn parse_evaluate_input(arguments: &Value) -> Result<BrowserEvaluateInput, SdkError> {
    BrowserEvaluateInput::deserialize(arguments).map_err(|error| {
        SdkError::InvalidArgument(format!("invalid browser_evaluate arguments: {error}"))
    })
}

#[async_trait]
impl Tool for BrowserEvaluateTool {
    fn descriptor(&self) -> ToolDescriptor {
        #[expect(
            clippy::expect_used,
            reason = "the handle is a non-empty string constant that always validates"
        )]
        let eval_handle = ResourceHandleId::new(BROWSER_EVAL_CAPABILITY_HANDLE)
            .expect("static capability handle valid");
        ToolDescriptor {
            tool_id: BROWSER_EVALUATE_TOOL_ID.to_owned(),
            description: "Execute JavaScript inside an open browser tab via CDP `Runtime.evaluate` (`SchedulingClass::Exec`, `ApprovalSeverity::High`, gated by `browser-eval`)."
                .to_owned(),
            input_schema_json: json!({
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "name": { "type": "string", "description": "Managed tab identifier (default 'main')." },
                    "expression": { "type": "string", "description": "JavaScript expression to evaluate." },
                    "code": { "type": "string", "description": "Alias of `expression`." }
                }
            }),
            scheduling_class: SchedulingClass::Exec,
            conflict_footprint: None,
            approval_severity: ApprovalSeverity::High,
            speculation_class: SpeculationClass::None,
            mount_mode: MountMode::LazyXdev,
            required_capabilities: vec![CapabilitySpec::ProcessSpawn {
                allowed_program_handles: vec![eval_handle],
                allow_network: true,
            }],
        }
    }

    fn invocation_capabilities(&self, arguments: &Value) -> Result<Vec<CapabilitySpec>, SdkError> {
        let input = parse_evaluate_input(arguments)?;
        let mut capabilities = self.descriptor().required_capabilities;
        capabilities.extend(page_capabilities(
            &self.supervisor,
            CallPage::ShownIn(input.name.as_deref()),
        )?);
        Ok(capabilities)
    }

    fn invocation_footprint(&self, arguments: &Value) -> Option<ConflictFootprint> {
        tab_footprint(parse_evaluate_input(arguments).ok()?.name.as_deref(), false)
    }

    async fn execute(
        &self,
        invocation: ToolInvocation,
        mut ctx: ToolExecutionContext,
    ) -> Result<ToolOutput, SdkError> {
        if ctx.cancel.is_cancelled() {
            return Err(SdkError::Cancelled(
                "browser_evaluate cancelled before execution".to_owned(),
            ));
        }

        let input = parse_evaluate_input(&invocation.arguments_json)?;

        let expr = input
            .expression
            .as_deref()
            .or(input.code.as_deref())
            .unwrap_or("");
        until_cancelled(&mut ctx.cancel, async {
            let mut sup = self.supervisor.lock().await;
            let res = sup
                .evaluate_js(
                    input.name.as_deref(),
                    expr,
                    &invocation.granted_capabilities,
                )
                .await?;
            Ok(evaluation_output(res))
        })
        .await
    }
}
