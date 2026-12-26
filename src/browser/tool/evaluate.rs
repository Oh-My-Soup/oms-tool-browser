//! Dedicated high-privilege `browser_evaluate` tool (`R13`, `CS-37`).

use std::sync::Arc;

use async_trait::async_trait;
use oms_contracts::{
    ApprovalSeverity, CapabilitySpec, ConflictFootprint, ContentBlock, MountMode, ResourceHandleId,
    SchedulingClass, SpeculationClass, ToolDescriptor, ToolInvocation, ToolOutput,
};
use oms_sdk::{SdkError, Tool, ToolExecutionContext};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::Mutex;

use super::{CallPage, page_capabilities, tab_footprint, until_cancelled};
use crate::{
    aria::MAX_PAGE_TEXT_BYTES,
    browser::{config::BrowserToolConfig, supervisor::BrowserSupervisor},
    policy::BROWSER_EVAL_CAPABILITY_HANDLE,
};

/// Dedicated high-privilege evaluation tool identifier advertised by [`BrowserEvaluateTool`].
pub const BROWSER_EVALUATE_TOOL_ID: &str = "browser_evaluate";

/// Maximum serialized evaluation result byte budget (`CS-37`).
pub const MAX_EVAL_RESULT_BYTES: usize = MAX_PAGE_TEXT_BYTES;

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
/// (`tool_id = "browser_evaluate"`), strictly gated behind `BROWSER_EVAL_CAPABILITY_HANDLE` (`R13`)
/// with bounded result serialization (`CS-37`).
#[derive(Clone, Debug)]
pub struct BrowserEvaluateTool {
    supervisor: Arc<Mutex<BrowserSupervisor>>,
    max_result_bytes: usize,
}

impl BrowserEvaluateTool {
    /// Construct a [`BrowserEvaluateTool`] backed by a shared [`BrowserSupervisor`].
    pub fn new(supervisor: Arc<Mutex<BrowserSupervisor>>) -> Self {
        Self {
            supervisor,
            max_result_bytes: MAX_EVAL_RESULT_BYTES,
        }
    }

    /// Construct a standalone [`BrowserEvaluateTool`] owning a fresh [`BrowserSupervisor`].
    pub fn from_config(config: BrowserToolConfig) -> Self {
        Self::new(Arc::new(Mutex::new(BrowserSupervisor::new(config))))
    }

    /// Tighten the per-call serialized result byte limit (never exceeds [`MAX_EVAL_RESULT_BYTES`]).
    pub fn with_max_result_bytes(mut self, max_bytes: usize) -> Self {
        self.max_result_bytes = max_bytes.clamp(64, MAX_EVAL_RESULT_BYTES);
        self
    }

    /// Borrow the underlying [`BrowserSupervisor`].
    pub fn supervisor(&self) -> &Arc<Mutex<BrowserSupervisor>> {
        &self.supervisor
    }
}

fn parse_evaluate_input(arguments: &Value) -> Result<BrowserEvaluateInput, SdkError> {
    BrowserEvaluateInput::deserialize(arguments).map_err(|error| {
        SdkError::InvalidArgument(format!("invalid browser_evaluate arguments: {error}"))
    })
}

/// Bound and format the result of a `Runtime.evaluate` call (`CS-37`).
pub(super) fn evaluation_output(mut details: Value, max_bytes: usize) -> ToolOutput {
    let limit = max_bytes.clamp(64, MAX_EVAL_RESULT_BYTES);
    let value = details.get("value").unwrap_or(&Value::Null).to_string();
    let original_bytes = value.len();
    let kept = value.floor_char_boundary(limit);
    let mut text = format!(
        "Evaluated expression: {}",
        value.get(..kept).unwrap_or_default()
    );
    let mut truncated = false;

    if kept < original_bytes {
        truncated = true;
        let missing = original_bytes.saturating_sub(kept);
        text = format!("{text}\n[value cut: {missing} bytes left out]");
        if let Some(obj) = details.as_object_mut() {
            obj.insert(
                "value".to_owned(),
                json!(value.get(..kept).unwrap_or_default()),
            );
            obj.insert("original_bytes".to_owned(), json!(original_bytes));
        }
    }

    if let Some(desc) = details
        .get("description")
        .and_then(Value::as_str)
        .map(str::to_owned)
    {
        if desc.len() > limit {
            truncated = true;
            let desc_kept = desc.floor_char_boundary(limit);
            if let Some(obj) = details.as_object_mut() {
                obj.insert(
                    "description".to_owned(),
                    json!(desc.get(..desc_kept).unwrap_or_default()),
                );
            }
        }
    }

    if truncated {
        if let Some(obj) = details.as_object_mut() {
            obj.insert("truncated".to_owned(), json!(true));
        }
    }

    ToolOutput {
        content_blocks: vec![ContentBlock::Text { text }],
        details_json: details,
        is_error: false,
        artifacts: Vec::new(),
    }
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
        let max_bytes = self.max_result_bytes;
        until_cancelled(&mut ctx.cancel, async {
            let mut sup = self.supervisor.lock().await;
            let res = sup
                .evaluate_js_with_limit(
                    input.name.as_deref(),
                    expr,
                    max_bytes,
                    &invocation.granted_capabilities,
                )
                .await?;
            Ok(evaluation_output(res, max_bytes))
        })
        .await
    }
}
