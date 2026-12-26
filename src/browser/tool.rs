//! The `browser` and `browser_evaluate` tools.

mod dispatch;
mod evaluate;
mod file_access;
mod input;
mod render;
mod state_dispatch;

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    future::Future,
    sync::Arc,
};

use async_trait::async_trait;
use oms_contracts::{
    ApprovalSeverity, BlobRef, CapabilitySpec, ConflictFootprint, MountMode, NetworkProtocol,
    RedirectPolicy, ResourceHandleId, SchedulingClass, SecretHandleId, SpeculationClass,
    ToolDescriptor, ToolInvocation, ToolOutput,
};
use oms_sdk::{CancelSignal, SdkError, Tool, ToolExecutionContext};
use serde_json::Value;
use tokio::sync::Mutex;

pub use self::evaluate::{BROWSER_EVALUATE_TOOL_ID, BrowserEvaluateTool, MAX_EVAL_RESULT_BYTES};
use self::{
    file_access::{add_files, file_capabilities},
    input::{BrowserToolInput, browser_tool_input_schema, parse_browser_input},
};
use crate::{
    aria::{AriaRefTarget, CompiledAriaSnapshot, MAX_PAGE_TEXT_BYTES},
    browser::{config::BrowserToolConfig, supervisor::BrowserSupervisor, tab::normalize_tab_name},
    policy::{
        BROWSER_NAV_CAPABILITY_HANDLE, BROWSER_STORAGE_STATE_EXPORT_OPERATION,
        BROWSER_STORAGE_STATE_IMPORT_OPERATION, BROWSER_STORAGE_STATE_SECRET_HANDLE,
        BrowserActionKind, NormalizedOrigin, classify_browser_action,
    },
    storage::resolve_host_only_cookie_url,
};

/// Canonical tool identifier advertised by [`BrowserTool`].
pub const BROWSER_TOOL_ID: &str = "browser";

/// Host callback that stores a screenshot, so that the model can be shown the image of an
/// [`oms_contracts::ContentBlock::ImageRef`].
///
/// Arguments: `(blob_ref, media_type, image_bytes)`.
pub type ImageBlobRecorder =
    Arc<dyn Fn(&BlobRef, &str, &[u8]) -> Result<(), SdkError> + Send + Sync>;

/// Primary OMS Slot 3 Browser Tool (`tool_id = "browser"`).
#[derive(Clone)]
pub struct BrowserTool {
    supervisor: Arc<Mutex<BrowserSupervisor>>,
    default_cdp_ws_url: String,
    image_blob_recorder: Option<ImageBlobRecorder>,
}

impl fmt::Debug for BrowserTool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BrowserTool")
            .field("supervisor", &self.supervisor)
            .field("default_cdp_ws_url", &self.default_cdp_ws_url)
            .field(
                "has_image_blob_recorder",
                &self.image_blob_recorder.is_some(),
            )
            .finish()
    }
}

impl BrowserTool {
    /// Construct a [`BrowserTool`] owning a fresh instance-scoped [`BrowserSupervisor`].
    pub fn new(config: BrowserToolConfig) -> Self {
        let default_cdp_ws_url = config.cdp_ws_url.clone();
        Self {
            supervisor: Arc::new(Mutex::new(BrowserSupervisor::new(config))),
            default_cdp_ws_url,
            image_blob_recorder: None,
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
            image_blob_recorder: None,
        }
    }

    /// Attach an [`ImageBlobRecorder`] that gets every screenshot. Without one a screenshot can be
    /// saved, but the result has no image.
    pub fn with_image_blob_recorder(mut self, recorder: ImageBlobRecorder) -> Self {
        self.image_blob_recorder = Some(recorder);
        self
    }

    /// Borrow the underlying instance-scoped [`BrowserSupervisor`].
    pub fn supervisor(&self) -> &Arc<Mutex<BrowserSupervisor>> {
        &self.supervisor
    }

    /// Rights to workspace files that a call needs. While another call holds the supervisor it is
    /// unknown where downloads go, so a call that sets their folder is then refused when it runs.
    fn file_capabilities(&self, input: &BrowserToolInput) -> Result<Vec<CapabilitySpec>, SdkError> {
        let downloads_in_workspace = self
            .supervisor
            .try_lock()
            .is_ok_and(|supervisor| supervisor.downloads_in_workspace());
        file_capabilities(input, downloads_in_workspace)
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

/// The page that a call opens or uses.
#[derive(Clone, Copy)]
pub(super) enum CallPage<'a> {
    Blank,
    Url(&'a str),
    ShownIn(Option<&'a str>),
}

/// Page origins that a call needs: the one of `page`, and those that the user has allowed for
/// every page. It does no I/O.
///
/// If another call holds the supervisor, only what the arguments say is known. The call is then
/// refused when it runs, because it lacks the origin of its tab.
pub(super) fn page_capabilities(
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
pub(super) fn reported_refs(snapshot: &CompiledAriaSnapshot) -> BTreeMap<&str, &AriaRefTarget> {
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

/// Calls on one tab run one after the other. A call that touches all tabs waits for all others.
pub(super) fn tab_footprint(tab: Option<&str>, all_tabs: bool) -> Option<ConflictFootprint> {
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

/// Run a call until it ends or is cancelled. Typing a long text or a script that never ends would
/// otherwise go on, and hold the browser, after the user gave up.
pub(super) async fn until_cancelled(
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

#[async_trait]
impl Tool for BrowserTool {
    fn descriptor(&self) -> ToolDescriptor {
        ToolDescriptor {
            tool_id: BROWSER_TOOL_ID.to_owned(),
            description: "Pure-Rust CDP browser automation with managed auto-launch, ARIA accessibility snapshots & diffing (`[ref=e1]`), multimodal `ImageRef` screenshots, rich selectors/actions, HAR/console/network telemetry, cookies/storage state, downloads, dialogs, emulation, tracing, a11y audits, SSRF + redirect origin fencing (`B5`), and explicit `BrowserEval` gating."
                .to_owned(),
            input_schema_json: browser_tool_input_schema(),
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
                let page = match input.url.as_deref().map(str::trim) {
                    None | Some("" | "about:blank") => CallPage::Blank,
                    Some(url) => CallPage::Url(url),
                };
                capabilities.extend(page_capabilities(&self.supervisor, page)?);
            }
            BrowserActionKind::StorageState => {
                capabilities.extend(page_capabilities(
                    &self.supervisor,
                    CallPage::ShownIn(input.name.as_deref()),
                )?);
                let op = input
                    .operation
                    .as_deref()
                    .unwrap_or("export")
                    .trim()
                    .to_ascii_lowercase();
                #[expect(
                    clippy::expect_used,
                    reason = "the handle is a non-empty string constant that always validates"
                )]
                let secret_handle = SecretHandleId::new(BROWSER_STORAGE_STATE_SECRET_HANDLE)
                    .expect("static secret handle valid");
                if op == "export" {
                    if let Ok(supervisor) = self.supervisor.try_lock() {
                        let destination_origin =
                            supervisor.shown_origin(input.name.as_deref())?.map_or_else(
                                || "about:blank".to_owned(),
                                |orig| orig.as_str().to_owned(),
                            );
                        capabilities.push(CapabilitySpec::SecretUse {
                            secret_handle,
                            destination_origin,
                            operation: BROWSER_STORAGE_STATE_EXPORT_OPERATION.to_owned(),
                        });
                    }
                } else if op == "import" {
                    let mut target_origins = BTreeSet::new();
                    let mut fallback_origin: Option<String> = None;
                    if let Ok(supervisor) = self.supervisor.try_lock() {
                        if let Some(orig) = supervisor.shown_origin(input.name.as_deref())? {
                            let canonical = orig.as_str().to_owned();
                            fallback_origin = Some(canonical.clone());
                            target_origins.insert(canonical);
                        }
                    }
                    if let Some(inline) = &input.storage_state {
                        let fallback = fallback_origin.as_deref();
                        for cookie in &inline.cookies {
                            if let Ok(cookie_url) = resolve_host_only_cookie_url(cookie, fallback) {
                                if let Ok(orig) = NormalizedOrigin::parse(&cookie_url) {
                                    target_origins.insert(orig.as_str().to_owned());
                                }
                            }
                        }
                        for origin_block in &inline.origins {
                            if let Ok(orig) = NormalizedOrigin::parse(&origin_block.origin) {
                                target_origins.insert(orig.as_str().to_owned());
                            }
                        }
                    }
                    if target_origins.is_empty() {
                        target_origins.insert("about:blank".to_owned());
                    }
                    for destination_origin in target_origins {
                        capabilities.push(CapabilitySpec::SecretUse {
                            secret_handle: secret_handle.clone(),
                            destination_origin,
                            operation: BROWSER_STORAGE_STATE_IMPORT_OPERATION.to_owned(),
                        });
                    }
                }
            }
            _ => capabilities.extend(page_capabilities(
                &self.supervisor,
                CallPage::ShownIn(input.name.as_deref()),
            )?),
        }
        capabilities.extend(self.file_capabilities(&input)?);
        Ok(capabilities)
    }

    fn invocation_footprint(&self, arguments: &Value) -> Option<ConflictFootprint> {
        let input = parse_browser_input(arguments).ok()?;
        let all_tabs = match input.action {
            BrowserActionKind::Tabs | BrowserActionKind::Mode => true,
            BrowserActionKind::Close => input.all.unwrap_or(false),
            _ => false,
        };
        let mut footprint = tab_footprint(input.name.as_deref(), all_tabs)?;
        add_files(&mut footprint, self.file_capabilities(&input).ok()?);
        Some(footprint)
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
