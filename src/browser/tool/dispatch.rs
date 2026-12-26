//! Action dispatch for [`BrowserTool`](super::BrowserTool).

use std::fmt::Write as _;

use oms_contracts::{CapabilitySpec, ContentBlock, ToolArtifact, ToolOutput};
use oms_sdk::SdkError;
use serde_json::{Value, json};

use super::{
    BrowserTool,
    evaluate::{MAX_EVAL_RESULT_BYTES, evaluation_output},
    file_access::{authorize_files, file_capabilities},
    input::BrowserToolInput,
    render::{a11y_text, console_text, network_text, tabs_text},
    reported_refs,
    state_dispatch::{
        run_cookies_action, run_dialog_action, run_downloads_action, run_snapshot_diff,
        run_storage_state_action,
    },
};
use crate::{
    aria::AriaSnapshotOptions,
    browser::supervisor::{
        BrowserScreenshot, DragTarget, ScreenshotCaptureOptions, WaitSelectorState, WaitTextOptions,
    },
    emulation::EmulationOptions,
    policy::BrowserActionKind,
    telemetry::{ConsoleQuery, NetworkQuery},
};

impl BrowserTool {
    pub(super) async fn run_action(
        &self,
        input: &BrowserToolInput,
        granted: &[CapabilitySpec],
    ) -> Result<ToolOutput, SdkError> {
        let mut sup = self.supervisor.lock().await;
        let files = file_capabilities(input, sup.downloads_in_workspace())?;
        authorize_files(&files, granted)?;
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
                let opts = AriaSnapshotOptions {
                    interactive_only: input.interactive_only.unwrap_or(false),
                    compact: input.compact.unwrap_or(false),
                    max_depth: input.max_depth,
                };
                if input.diff == Some(true) {
                    return run_snapshot_diff(&mut sup, input.name.as_deref(), opts, granted).await;
                }
                let snap = sup
                    .snapshot_tab(input.name.as_deref(), opts, granted)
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
                });
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text { text: rendered }],
                    details_json: details,
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }

            BrowserActionKind::SnapshotDiff => {
                let opts = AriaSnapshotOptions {
                    interactive_only: input.interactive_only.unwrap_or(false),
                    compact: input.compact.unwrap_or(false),
                    max_depth: input.max_depth,
                };
                run_snapshot_diff(&mut sup, input.name.as_deref(), opts, granted).await
            }

            BrowserActionKind::Click => {
                let coords = parse_xy_pair(input.x, input.y, "click")?;
                let res = sup
                    .click(
                        input.name.as_deref(),
                        input.target_selector(),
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

            BrowserActionKind::Hover => {
                let coords = parse_xy_pair(input.x, input.y, "hover")?;
                let res = sup
                    .hover(
                        input.name.as_deref(),
                        input.target_selector(),
                        coords,
                        granted,
                    )
                    .await?;
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text {
                        text: format!("Hovered target on tab: {res}"),
                    }],
                    details_json: res,
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }

            BrowserActionKind::Drag => {
                let source = match (
                    input.from_selector.as_deref().or(input.target_selector()),
                    input.from_x,
                    input.from_y,
                ) {
                    (Some(sel), _, _) => DragTarget::Selector(sel.to_owned()),
                    (None, Some(x), Some(y)) => DragTarget::Point { x, y },
                    _ => {
                        return Err(SdkError::InvalidArgument(
                            "`drag` requires `from_selector` or (`from_x`, `from_y`)".to_owned(),
                        ));
                    }
                };
                let destination = match (input.to_selector.as_deref(), input.to_x, input.to_y) {
                    (Some(sel), _, _) => DragTarget::Selector(sel.to_owned()),
                    (None, Some(x), Some(y)) => DragTarget::Point { x, y },
                    _ => {
                        return Err(SdkError::InvalidArgument(
                            "`drag` requires `to_selector` or (`to_x`, `to_y`)".to_owned(),
                        ));
                    }
                };
                let res = sup
                    .drag(
                        input.name.as_deref(),
                        source,
                        destination,
                        input.steps,
                        granted,
                    )
                    .await?;
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text {
                        text: format!("Dragged pointer on tab: {res}"),
                    }],
                    details_json: res,
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }

            BrowserActionKind::Scroll => {
                let coords = parse_xy_pair(input.x, input.y, "scroll")?;
                let res = sup
                    .scroll(
                        input.name.as_deref(),
                        input.target_selector(),
                        input.delta_x.unwrap_or(0.0),
                        input.delta_y.unwrap_or(0.0),
                        coords,
                        granted,
                    )
                    .await?;
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text {
                        text: format!("Scrolled page on tab: {res}"),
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
                        input.target_selector(),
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
                let target = input.target_selector().ok_or_else(|| {
                    SdkError::InvalidArgument("`fill` requires `ref` or `selector`".to_owned())
                })?;
                let val = input
                    .value
                    .as_deref()
                    .or(input.text.as_deref())
                    .ok_or_else(|| {
                        SdkError::InvalidArgument("`fill` requires `value` or `text`".to_owned())
                    })?;
                let res = sup
                    .fill(input.name.as_deref(), target, val, granted)
                    .await?;
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text {
                        text: format!("Filled `{target}` with {} chars", val.chars().count()),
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
                    .press_key(input.name.as_deref(), input.target_selector(), key, granted)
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

            BrowserActionKind::SelectOption => {
                let target = input.target_selector().ok_or_else(|| {
                    SdkError::InvalidArgument(
                        "`select_option` requires `selector` or `ref`".to_owned(),
                    )
                })?;
                let res = sup
                    .select_option(
                        input.name.as_deref(),
                        target,
                        input.select_option_criteria(),
                        granted,
                    )
                    .await?;
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text {
                        text: format!("Selected option(s) on `{target}`"),
                    }],
                    details_json: res,
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }

            BrowserActionKind::SetChecked => {
                let target = input.target_selector().ok_or_else(|| {
                    SdkError::InvalidArgument(
                        "`set_checked` requires `selector` or `ref`".to_owned(),
                    )
                })?;
                let checked = input.checked.ok_or_else(|| {
                    SdkError::InvalidArgument("`set_checked` requires `checked` boolean".to_owned())
                })?;
                let res = sup
                    .set_checked(input.name.as_deref(), target, checked, granted)
                    .await?;
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text {
                        text: format!("Set checked={checked} on `{target}`"),
                    }],
                    details_json: res,
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }

            BrowserActionKind::UploadFile => {
                let target = input.target_selector().ok_or_else(|| {
                    SdkError::InvalidArgument(
                        "`upload_file` requires `selector` or `ref`".to_owned(),
                    )
                })?;
                let files = input.upload_paths();
                if files.is_empty() {
                    return Err(SdkError::InvalidArgument(
                        "`upload_file` requires `files` or `path`".to_owned(),
                    ));
                }
                let res = sup
                    .upload_file(input.name.as_deref(), target, files, granted)
                    .await?;
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text {
                        text: format!("Uploaded {} file(s) to `{target}`", files.len()),
                    }],
                    details_json: res,
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }

            BrowserActionKind::WaitForSelector => {
                let target = input.target_selector().ok_or_else(|| {
                    SdkError::InvalidArgument(
                        "`wait_for_selector` requires `selector` or `ref`".to_owned(),
                    )
                })?;
                let res = sup
                    .wait_for_selector(
                        input.name.as_deref(),
                        target,
                        input.state.unwrap_or(WaitSelectorState::Visible),
                        input.timeout_ms,
                        granted,
                    )
                    .await?;
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text {
                        text: format!("Selector `{target}` satisfied wait condition"),
                    }],
                    details_json: res,
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }

            BrowserActionKind::WaitForText => {
                let text = input.text.as_deref().ok_or_else(|| {
                    SdkError::InvalidArgument("`wait_for_text` requires `text`".to_owned())
                })?;
                let res = sup
                    .wait_for_text(
                        input.name.as_deref(),
                        text,
                        WaitTextOptions {
                            selector: input.target_selector().map(str::to_owned),
                            exact: input.exact.unwrap_or(false),
                            state: input.state.unwrap_or(WaitSelectorState::Visible),
                            timeout_ms: input.timeout_ms,
                        },
                        granted,
                    )
                    .await?;
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text {
                        text: format!("Text `{text}` satisfied wait condition"),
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
                let res = sup
                    .evaluate_js(input.name.as_deref(), expr, granted)
                    .await?;
                Ok(evaluation_output(res, MAX_EVAL_RESULT_BYTES))
            }

            BrowserActionKind::Screenshot | BrowserActionKind::ScreenshotDiff => {
                let diff_enabled = input.action == BrowserActionKind::ScreenshotDiff
                    || input.diff.unwrap_or(false);
                let opts = ScreenshotCaptureOptions {
                    format: input.format.clone(),
                    selector: input.target_selector().map(str::to_owned),
                    full_page: input.full_page.unwrap_or(false),
                    quality: input.quality,
                    save_path: input.effective_save_path().map(str::to_owned),
                    overwrite: input.overwrite.unwrap_or(false),
                    diff: diff_enabled,
                    diff_threshold: input.diff_threshold.unwrap_or(0.0),
                };
                let shot = sup
                    .capture_screenshot_with_options(input.name.as_deref(), opts, granted)
                    .await?;
                let mut text = format!(
                    "Captured coordinate-safe screenshot on `{}` ({}x{}, {}, {} bytes, sha256={}, blob_ref={})",
                    shot.tab_name,
                    shot.width,
                    shot.height,
                    shot.media_type,
                    shot.byte_size,
                    shot.sha256_hex,
                    shot.blob_ref
                );
                if let Some(saved) = &shot.saved_path {
                    text.push_str(", saved=");
                    text.push_str(saved);
                }
                if let Some(diff) = &shot.diff {
                    if write!(
                        text,
                        ", changed={}, rev={}, diff_ratio={:.4}",
                        diff.changed, diff.revision, diff.diff_ratio
                    )
                    .is_err()
                    {}
                }
                let image = self.record_image(&shot)?;
                if image.is_none() {
                    text.push_str("\nThe image is not shown, because this session does not store images. Use `save_path` to keep it as a file.");
                }
                let (image_block, artifact) = image.unzip();
                let mut content_blocks = vec![ContentBlock::Text { text }];
                content_blocks.extend(image_block);
                Ok(ToolOutput {
                    content_blocks,
                    details_json: serde_json::to_value(&shot).unwrap_or(Value::Null),
                    is_error: false,
                    artifacts: artifact.into_iter().collect(),
                })
            }

            BrowserActionKind::Console => {
                let query = ConsoleQuery {
                    level: input.level,
                    since_seq: input.since_seq,
                    limit: input.limit,
                    clear: input.clear.unwrap_or(false),
                };
                let snap = sup
                    .console_messages(input.name.as_deref(), &query, granted)
                    .await?;
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text {
                        text: console_text(&snap),
                    }],
                    details_json: serde_json::to_value(&snap).unwrap_or(Value::Null),
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }

            BrowserActionKind::Network => {
                let query = NetworkQuery {
                    filter: input.filter.clone(),
                    method: input.method.clone(),
                    resource_type: input.resource_type.clone(),
                    status: input.status,
                    since_seq: input.since_seq,
                    limit: input.limit,
                    clear: input.clear.unwrap_or(false),
                };
                let snap = sup
                    .network_requests(input.name.as_deref(), &query, granted)
                    .await?;
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text {
                        text: network_text(&snap),
                    }],
                    details_json: serde_json::to_value(&snap).unwrap_or(Value::Null),
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }

            BrowserActionKind::Har => {
                let res = sup
                    .export_har(
                        input.name.as_deref(),
                        input.effective_save_path(),
                        input.overwrite.unwrap_or(false),
                        input.limit,
                        granted,
                    )
                    .await?;
                let count = res.get("entry_count").and_then(Value::as_u64).unwrap_or(0);
                let saved = saved_file_text(res.get("saved_path").and_then(Value::as_str));
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text {
                        text: format!(
                            "Exported HAR 1.2 log with {count} entries (sensitive headers redacted){saved}"
                        ),
                    }],
                    details_json: res,
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }

            BrowserActionKind::Cookies => run_cookies_action(&mut sup, input, granted).await,

            BrowserActionKind::StorageState => {
                run_storage_state_action(&mut sup, input, granted).await
            }

            BrowserActionKind::Downloads => run_downloads_action(&mut sup, input, granted).await,

            BrowserActionKind::Dialog => run_dialog_action(&mut sup, input, granted).await,

            BrowserActionKind::Emulate => {
                let opts = EmulationOptions {
                    viewport: input.viewport,
                    device: input.device.clone(),
                    user_agent: input.user_agent.clone(),
                    geolocation: input.geolocation,
                    clear_geolocation: input.clear_geolocation.unwrap_or(false),
                    timezone_id: input.timezone_id.clone(),
                    locale: input.locale.clone(),
                    color_scheme: input.color_scheme.clone(),
                    reduced_motion: input.reduced_motion,
                    offline: input.offline,
                };
                let res = sup.emulate(input.name.as_deref(), opts, granted).await?;
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text {
                        text: format!("Applied browser emulation overrides: {res}"),
                    }],
                    details_json: res,
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }

            BrowserActionKind::TraceStart => {
                let res = sup
                    .trace_start(
                        input.name.as_deref(),
                        input.categories.as_deref(),
                        input.screenshots.unwrap_or(false),
                        granted,
                    )
                    .await?;
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text {
                        text: "Started CDP performance trace".to_owned(),
                    }],
                    details_json: res,
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }

            BrowserActionKind::TraceStop => {
                let report = sup
                    .trace_stop(
                        input.name.as_deref(),
                        input.effective_save_path(),
                        input.overwrite.unwrap_or(false),
                        granted,
                    )
                    .await?;
                let text = format!(
                    "Stopped CDP trace: {} event(s), {} bytes (truncated={}){}",
                    report.event_count,
                    report.byte_size,
                    report.truncated,
                    saved_file_text(report.saved_path.as_deref())
                );
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text { text }],
                    details_json: serde_json::to_value(&report).unwrap_or(Value::Null),
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }

            BrowserActionKind::A11yAudit => {
                let report = sup
                    .a11y_audit(input.name.as_deref(), input.rules.as_deref(), granted)
                    .await?;
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text {
                        text: a11y_text(&report),
                    }],
                    details_json: serde_json::to_value(&report).unwrap_or(Value::Null),
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }

            BrowserActionKind::Tabs => {
                let (managed, targets) = sup.list_tabs().await?;
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text {
                        text: tabs_text(&managed, targets.len()),
                    }],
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

    /// Hand a screenshot to the host. A reference to an image that nobody stored would lead to
    /// nothing, so there is none without a recorder.
    fn record_image(
        &self,
        shot: &BrowserScreenshot,
    ) -> Result<Option<(ContentBlock, ToolArtifact)>, SdkError> {
        let Some(record) = &self.image_blob_recorder else {
            return Ok(None);
        };
        record(&shot.blob_ref, &shot.media_type, &shot.bytes)?;
        Ok(Some((shot.to_content_block(), shot.to_tool_artifact())))
    }
}

/// Where a file went that is too large for the text of a result.
fn saved_file_text(saved_path: Option<&str>) -> String {
    saved_path.map_or_else(
        || ". It was not saved: pass `save_path` to get it as a file".to_owned(),
        |path| format!(", saved={path}"),
    )
}

fn parse_xy_pair(
    x: Option<f64>,
    y: Option<f64>,
    action: &str,
) -> Result<Option<(f64, f64)>, SdkError> {
    match (x, y) {
        (Some(px), Some(py)) => Ok(Some((px, py))),
        (None, None) => Ok(None),
        _ => Err(SdkError::InvalidArgument(format!(
            "`{action}` requires both `x` and `y` when targeting by coordinates"
        ))),
    }
}
