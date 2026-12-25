//! Telemetry, cookies, `storage_state`, downloads, dialog, and snapshot-diff dispatch helpers for
//! [`BrowserTool`](super::BrowserTool).

use std::fs;

use oms_contracts::{CapabilitySpec, ContentBlock, ToolOutput};
use oms_sdk::SdkError;
use serde_json::{Value, json};

use super::{input::BrowserToolInput, reported_refs};
use crate::{
    aria::AriaSnapshotOptions,
    aria_diff::AriaSnapshotDiffResult,
    browser::BrowserSupervisor,
    path_confinement::resolve_confined_existing_file,
    storage::{BrowserStorageState, redact_cookies_for_log},
};

pub(super) async fn run_snapshot_diff(
    sup: &mut BrowserSupervisor,
    name: Option<&str>,
    opts: AriaSnapshotOptions,
    granted: &[CapabilitySpec],
) -> Result<ToolOutput, SdkError> {
    let (snap, diff) = sup.snapshot_tab_diff(name, opts, granted).await?;
    let text = match &diff {
        AriaSnapshotDiffResult::Full { revision, snapshot } => {
            format!("## ARIA Snapshot (rev {revision}, full)\n```yaml\n{snapshot}\n```")
        }
        AriaSnapshotDiffResult::Unchanged { revision } => {
            format!("ARIA snapshot unchanged (rev {revision})")
        }
        AriaSnapshotDiffResult::Delta {
            revision,
            base_revision,
            delta,
            ..
        } => {
            format!(
                "## ARIA Snapshot Diff (rev {base_revision} -> {revision})\n```diff\n{delta}\n```"
            )
        }
    };
    Ok(ToolOutput {
        content_blocks: vec![ContentBlock::Text { text }],
        details_json: json!({
            "diff": diff,
            "refs": reported_refs(&snap),
            "node_count": snap.node_count,
            "interactive_count": snap.interactive_count,
        }),
        is_error: false,
        artifacts: Vec::new(),
    })
}

pub(super) async fn run_cookies_action(
    sup: &mut BrowserSupervisor,
    input: &BrowserToolInput,
    granted: &[CapabilitySpec],
) -> Result<ToolOutput, SdkError> {
    let op = input
        .operation
        .as_deref()
        .unwrap_or("get")
        .trim()
        .to_ascii_lowercase();
    match op.as_str() {
        "get" | "list" => {
            let cookies = sup
                .get_cookies(input.name.as_deref(), input.urls.as_deref(), granted)
                .await?;
            let redacted = redact_cookies_for_log(&cookies);
            let names: Vec<&str> = redacted.iter().map(|entry| entry.name.as_str()).collect();
            let text = format!(
                "Retrieved {} cookie(s) (values redacted in logs): {}",
                redacted.len(),
                names.join(", ")
            );
            let mut details = json!({
                "cookie_count": redacted.len(),
                "cookies": redacted,
            });
            if input.include_values == Some(true) {
                if let Some(obj) = details.as_object_mut() {
                    obj.insert(
                        "raw_cookies".to_owned(),
                        serde_json::to_value(&cookies).unwrap_or(Value::Null),
                    );
                }
            }
            Ok(ToolOutput {
                content_blocks: vec![ContentBlock::Text { text }],
                details_json: details,
                is_error: false,
                artifacts: Vec::new(),
            })
        }
        "set" => {
            let cookies = input.cookies.as_deref().ok_or_else(|| {
                SdkError::InvalidArgument("`cookies` set requires `cookies` array".to_owned())
            })?;
            let count = sup
                .set_cookies(input.name.as_deref(), cookies, granted)
                .await?;
            Ok(ToolOutput {
                content_blocks: vec![ContentBlock::Text {
                    text: format!("Applied {count} cookie(s) (values redacted)"),
                }],
                details_json: json!({
                    "applied_count": count,
                    "cookies": redact_cookies_for_log(cookies),
                }),
                is_error: false,
                artifacts: Vec::new(),
            })
        }
        "clear" | "delete" => {
            let res = sup
                .clear_cookies(
                    input.name.as_deref(),
                    input.cookie_names.as_deref(),
                    granted,
                )
                .await?;
            Ok(ToolOutput {
                content_blocks: vec![ContentBlock::Text {
                    text: format!("Cleared cookies: {res}"),
                }],
                details_json: res,
                is_error: false,
                artifacts: Vec::new(),
            })
        }
        other => Err(SdkError::InvalidArgument(format!(
            "unsupported `cookies` operation `{other}`; expected `get`, `set`, or `clear`"
        ))),
    }
}

pub(super) async fn run_storage_state_action(
    sup: &mut BrowserSupervisor,
    input: &BrowserToolInput,
    granted: &[CapabilitySpec],
) -> Result<ToolOutput, SdkError> {
    let op = input
        .operation
        .as_deref()
        .unwrap_or("export")
        .trim()
        .to_ascii_lowercase();
    match op.as_str() {
        "export" => {
            let (state, saved_path) = sup
                .export_storage_state(input.name.as_deref(), input.effective_save_path(), granted)
                .await?;
            let text = format!(
                "Exported storage state ({} cookie(s), {} origin(s); sensitive values redacted)",
                state.cookies.len(),
                state.origins.len()
            );
            let mut details = json!({
                "cookie_count": state.cookies.len(),
                "origin_count": state.origins.len(),
                "saved_path": saved_path,
                "summary": state.redacted_summary(),
            });
            if input.include_values == Some(true) {
                if let Some(obj) = details.as_object_mut() {
                    obj.insert(
                        "storage_state".to_owned(),
                        serde_json::to_value(&state).unwrap_or(Value::Null),
                    );
                }
            }
            Ok(ToolOutput {
                content_blocks: vec![ContentBlock::Text { text }],
                details_json: details,
                is_error: false,
                artifacts: Vec::new(),
            })
        }
        "import" => {
            let loaded_state = if let Some(inline) = &input.storage_state {
                inline.clone()
            } else if let Some(path) = input.effective_save_path() {
                let root = sup.config().workspace_root.as_deref().ok_or_else(|| {
                    SdkError::InvalidArgument(
                        "importing storage_state from `path` requires configured `workspace_root`"
                            .to_owned(),
                    )
                })?;
                let file_path = resolve_confined_existing_file(root, path)?;
                let raw = fs::read(&file_path).map_err(|error| {
                    SdkError::InvalidArgument(format!("failed reading storage_state file: {error}"))
                })?;
                serde_json::from_slice::<BrowserStorageState>(&raw).map_err(|error| {
                    SdkError::InvalidArgument(format!("invalid storage_state JSON: {error}"))
                })?
            } else {
                return Err(SdkError::InvalidArgument(
                    "`storage_state` import requires `storage_state` object or confined `path`"
                        .to_owned(),
                ));
            };
            let res = sup
                .import_storage_state(
                    input.name.as_deref(),
                    &loaded_state,
                    input.clear.unwrap_or(false),
                    granted,
                )
                .await?;
            Ok(ToolOutput {
                content_blocks: vec![ContentBlock::Text {
                    text: format!(
                        "Imported storage state: {} cookie(s) applied (values redacted)",
                        loaded_state.cookies.len()
                    ),
                }],
                details_json: res,
                is_error: false,
                artifacts: Vec::new(),
            })
        }
        other => Err(SdkError::InvalidArgument(format!(
            "unsupported `storage_state` operation `{other}`; expected `export` or `import`"
        ))),
    }
}

pub(super) async fn run_downloads_action(
    sup: &mut BrowserSupervisor,
    input: &BrowserToolInput,
    granted: &[CapabilitySpec],
) -> Result<ToolOutput, SdkError> {
    let op = input
        .operation
        .as_deref()
        .unwrap_or_else(|| {
            if input.effective_save_path().is_some() {
                "set_dir"
            } else {
                "list"
            }
        })
        .trim()
        .to_ascii_lowercase();
    match op.as_str() {
        "set_dir" | "configure" => {
            let res = sup
                .set_download_dir(input.name.as_deref(), input.effective_save_path(), granted)
                .await?;
            Ok(ToolOutput {
                content_blocks: vec![ContentBlock::Text {
                    text: format!("Configured confined download directory: {res}"),
                }],
                details_json: res,
                is_error: false,
                artifacts: Vec::new(),
            })
        }
        "list" => {
            let (dir, list) = sup
                .list_downloads(input.name.as_deref(), input.clear.unwrap_or(false), granted)
                .await?;
            Ok(ToolOutput {
                content_blocks: vec![ContentBlock::Text {
                    text: format!("Tracked downloads: {}", list.len()),
                }],
                details_json: json!({
                    "download_dir": dir,
                    "downloads": list,
                }),
                is_error: false,
                artifacts: Vec::new(),
            })
        }
        other => Err(SdkError::InvalidArgument(format!(
            "unsupported `downloads` operation `{other}`; expected `list` or `set_dir`"
        ))),
    }
}

pub(super) async fn run_dialog_action(
    sup: &mut BrowserSupervisor,
    input: &BrowserToolInput,
    granted: &[CapabilitySpec],
) -> Result<ToolOutput, SdkError> {
    if input.clear_dialog_policy == Some(true) {
        let state = sup
            .set_dialog_policy(input.name.as_deref(), None, granted)
            .await?;
        return Ok(ToolOutput {
            content_blocks: vec![ContentBlock::Text {
                text: "Cleared JS dialog auto-handle policy".to_owned(),
            }],
            details_json: serde_json::to_value(&state).unwrap_or(Value::Null),
            is_error: false,
            artifacts: Vec::new(),
        });
    }
    if let Some(policy) = input.dialog_policy {
        let state = sup
            .set_dialog_policy(input.name.as_deref(), Some(policy), granted)
            .await?;
        return Ok(ToolOutput {
            content_blocks: vec![ContentBlock::Text {
                text: format!("Set JS dialog auto-handle policy to `{policy:?}`"),
            }],
            details_json: serde_json::to_value(&state).unwrap_or(Value::Null),
            is_error: false,
            artifacts: Vec::new(),
        });
    }
    if let Some(accept) = input.accept {
        let res = sup
            .handle_dialog(
                input.name.as_deref(),
                accept,
                input.prompt_text.as_deref(),
                granted,
            )
            .await?;
        let verb = if accept { "Accepted" } else { "Dismissed" };
        return Ok(ToolOutput {
            content_blocks: vec![ContentBlock::Text {
                text: format!("{verb} JS dialog"),
            }],
            details_json: res,
            is_error: false,
            artifacts: Vec::new(),
        });
    }
    let state = sup.dialog_state(input.name.as_deref(), granted).await?;
    Ok(ToolOutput {
        content_blocks: vec![ContentBlock::Text {
            text: format!("JS dialog open={}", state.open),
        }],
        details_json: serde_json::to_value(&state).unwrap_or(Value::Null),
        is_error: false,
        artifacts: Vec::new(),
    })
}
