//! Core page actions: snapshot, click, type, fill, press, evaluate, and multimodal screenshots.

use base64::Engine as _;
use oms_contracts::{BlobRef, CapabilitySpec, ContentBlock, ContentDigest, ToolArtifact};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::BrowserSupervisor;
use crate::{
    aria::{
        AriaRefTarget, AriaSnapshotOptions, CompiledAriaSnapshot, compile_aria_snapshot,
        parse_aria_ref_selector,
    },
    browser::{
        key_input::{dispatch_named_key, dispatch_text_keys},
        tab::{PageAccess, normalize_tab_name},
        tool::MAX_EVAL_RESULT_BYTES,
        viewport::{
            COORDINATE_SAFE_VIEWPORT_HEIGHT, COORDINATE_SAFE_VIEWPORT_WIDTH,
            validate_viewport_point,
        },
    },
    cdp::ViewportClip,
    error::BrowserError,
    path_confinement::write_confined_bytes,
    policy::{BrowserActionKind, classify_browser_action},
    screenshot::{ScreenshotDiffResult, ScreenshotImageRef},
};

/// Maximum JavaScript source bytes accepted by `evaluate` (`CS-37`).
pub const MAX_EVAL_EXPRESSION_BYTES: usize = 256 * 1024;

/// Options controlling screenshot capture, optional confined file save, and diffing.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ScreenshotCaptureOptions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selector: Option<String>,
    #[serde(default)]
    pub full_page: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quality: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub save_path: Option<String>,
    /// Replace a file that already exists at `save_path`.
    #[serde(default)]
    pub overwrite: bool,
    #[serde(default)]
    pub diff: bool,
    #[serde(default)]
    pub diff_threshold: f64,
}

/// Result returned by [`BrowserSupervisor::capture_screenshot`] and
/// [`BrowserSupervisor::capture_screenshot_with_options`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BrowserScreenshot {
    pub tab_name: String,
    pub width: u32,
    pub height: u32,
    pub coordinate_safe: bool,
    pub media_type: String,
    pub byte_size: usize,
    pub sha256_hex: String,
    pub blob_ref: BlobRef,
    pub digest: ContentDigest,
    pub data_base64: String,
    #[serde(skip)]
    pub bytes: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saved_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff: Option<ScreenshotDiffResult>,
}

impl BrowserScreenshot {
    /// Convert this capture into a [`ScreenshotImageRef`] holding raw bytes + digest + dimensions.
    pub fn to_image_ref(&self) -> Result<ScreenshotImageRef, BrowserError> {
        let raw = if self.bytes.is_empty() {
            base64::engine::general_purpose::STANDARD
                .decode(self.data_base64.trim())
                .map_err(|error| BrowserError::CdpProtocol {
                    code: None,
                    message: format!("invalid screenshot base64 payload: {error}"),
                })?
        } else {
            self.bytes.clone()
        };
        ScreenshotImageRef::from_bytes(raw, self.media_type.clone(), self.width, self.height)
    }

    /// Build a canonical multimodal [`ContentBlock::ImageRef`] for tool output.
    pub fn to_content_block(&self) -> ContentBlock {
        ContentBlock::ImageRef {
            blob_ref: self.blob_ref.clone(),
            media_type: self.media_type.clone(),
        }
    }

    /// Build a canonical [`ToolArtifact`] for durable screenshot artifact recording.
    pub fn to_tool_artifact(&self) -> ToolArtifact {
        let ext = match self.media_type.as_str() {
            "image/jpeg" => "jpg",
            "image/webp" => "webp",
            _ => "png",
        };
        ToolArtifact {
            name: format!("screenshot-{}.{ext}", self.tab_name),
            media_type: self.media_type.clone(),
            blob_ref: self.blob_ref.clone(),
            digest: self.digest.clone(),
            byte_size: u64::try_from(self.byte_size).unwrap_or(u64::MAX),
        }
    }
}

impl BrowserSupervisor {
    /// Capture an ARIA accessibility tree snapshot (`Accessibility.getFullAXTree`), compiling
    /// deterministic `[ref=e1]`, `[ref=e2]` handles + readable text summary and updating the tab's ref map.
    pub async fn snapshot_tab(
        &mut self,
        name: Option<&str>,
        options: AriaSnapshotOptions,
        granted_caps: &[CapabilitySpec],
    ) -> Result<CompiledAriaSnapshot, BrowserError> {
        let tab_name = normalize_tab_name(name);
        let mut access = self.begin_page_access(&tab_name, granted_caps).await?;
        let raw_nodes = access
            .client
            .accessibility_get_full_ax_tree(access.session_id.as_deref())
            .await?;
        self.check_page_origin(&tab_name, granted_caps, &mut access)
            .await?;
        let compiled = compile_aria_snapshot(&raw_nodes, options);

        if let Some(tab) = self.tabs.get_mut(&tab_name) {
            tab.aria_refs = compiled.refs.clone();
        }
        Ok(compiled)
    }

    /// Find the element of a `[ref=eN]` handle from the latest snapshot, scroll it into view and
    /// return it with the point to click. An error if a click there does not reach the element.
    pub(super) async fn resolve_ref_click_point(
        &mut self,
        tab_name: &str,
        raw_ref: &str,
        granted_caps: &[CapabilitySpec],
        access: &mut PageAccess,
    ) -> Result<(AriaRefTarget, f64, f64), BrowserError> {
        let canonical_ref = parse_aria_ref_selector(raw_ref).ok_or_else(|| {
            BrowserError::InvalidArgument(format!(
                "invalid ARIA ref `{raw_ref}`; expected `e1`, `@e1`, `aria-ref=e1`, or `[ref=e1]`"
            ))
        })?;
        let tab = self
            .tabs
            .get(tab_name)
            .ok_or_else(|| BrowserError::TabNotFound {
                tab_name: tab_name.to_owned(),
            })?;
        let target = tab.aria_refs.get(&canonical_ref).cloned().ok_or_else(|| {
            BrowserError::StaleAriaRef {
                aria_ref: canonical_ref.clone(),
            }
        })?;
        let viewport = tab.viewport;

        // The box of the snapshot does not know what was scrolled since.
        let session_id = access.session_id.as_deref();
        let pieces = match target.backend_node_id {
            Some(backend_id) => {
                let _ = access
                    .client
                    .dom_resolve_node(session_id, backend_id)
                    .await?;
                access
                    .client
                    .dom_scroll_into_view(session_id, backend_id)
                    .await?;
                access
                    .client
                    .dom_get_content_quads(session_id, backend_id)
                    .await?
            }
            None => target.bounds.into_iter().collect(),
        };
        let points: Vec<(f64, f64)> = pieces
            .iter()
            .filter_map(|piece| piece.click_point(viewport.width, viewport.height))
            .collect();
        let Some(&first) = points.first() else {
            self.check_page_origin(tab_name, granted_caps, access)
                .await?;
            return Err(BrowserError::InvalidArgument(format!(
                "`{canonical_ref}` is not visible, so it cannot be clicked"
            )));
        };

        // The boxes do not know what covers the element, or what a scrolled area cuts off.
        let reached = match target.backend_node_id {
            Some(backend_id) => {
                access
                    .client
                    .dom_first_reached_point(session_id, backend_id, &points)
                    .await?
            }
            None => Ok(first),
        };
        let (x, y) = match reached {
            Ok(point) => point,
            Err(tag) => {
                self.check_page_origin(tab_name, granted_caps, access)
                    .await?;
                let (x, y) = first;
                return Err(BrowserError::InvalidArgument(format!(
                    "`{canonical_ref}` was not clicked: it is covered or cut off at ({x}, {y}), where the page shows `{tag}`"
                )));
            }
        };
        Ok((target, x, y))
    }

    /// Click an element by `[ref=eN]` handle, rich selector, OR explicit `(x, y)` viewport coordinates.
    pub async fn click(
        &mut self,
        name: Option<&str>,
        aria_ref: Option<&str>,
        coords: Option<(f64, f64)>,
        granted_caps: &[CapabilitySpec],
    ) -> Result<Value, BrowserError> {
        let tab_name = normalize_tab_name(name);

        match (aria_ref, coords) {
            (Some(raw_target), _) => {
                if parse_aria_ref_selector(raw_target).is_some() {
                    let mut access = self.begin_page_access(&tab_name, granted_caps).await?;
                    let (target, x, y) = self
                        .resolve_ref_click_point(&tab_name, raw_target, granted_caps, &mut access)
                        .await?;
                    access
                        .client
                        .dispatch_left_click(access.session_id.as_deref(), x, y)
                        .await?;
                    Ok(json!({
                        "tab": tab_name,
                        "ref": target.aria_ref,
                        "role": target.role,
                        "name": target.name,
                        "backend_node_id": target.backend_node_id,
                        "x": x,
                        "y": y,
                    }))
                } else {
                    self.click_selector(Some(&tab_name), raw_target, granted_caps)
                        .await
                }
            }
            (None, Some((x, y))) => {
                let viewport = self
                    .tabs
                    .get(&tab_name)
                    .ok_or_else(|| BrowserError::TabNotFound {
                        tab_name: tab_name.clone(),
                    })?
                    .viewport;
                validate_viewport_point(x, y, viewport)?;
                let access = self.begin_page_access(&tab_name, granted_caps).await?;
                access
                    .client
                    .dispatch_left_click(access.session_id.as_deref(), x, y)
                    .await?;
                Ok(json!({
                    "tab": tab_name,
                    "x": x,
                    "y": y,
                }))
            }
            (None, None) => Err(BrowserError::InvalidArgument(
                "`click` requires `ref`, `selector`, or `x` and `y` coordinates".to_owned(),
            )),
        }
    }

    /// Type text into the active element (or click `aria_ref`/rich selector first to focus it).
    pub async fn type_text(
        &mut self,
        name: Option<&str>,
        aria_ref: Option<&str>,
        text: &str,
        granted_caps: &[CapabilitySpec],
    ) -> Result<Value, BrowserError> {
        let tab_name = normalize_tab_name(name);
        let mut access = self.begin_page_access(&tab_name, granted_caps).await?;
        let focused_ref = if let Some(raw_target) = aria_ref {
            let (label, x, y) = self
                .resolve_target_point(&tab_name, raw_target, granted_caps, &mut access)
                .await?;
            access
                .client
                .dispatch_left_click(access.session_id.as_deref(), x, y)
                .await?;
            // The click itself can make the page navigate.
            self.check_page_origin(&tab_name, granted_caps, &mut access)
                .await?;
            Some(label)
        } else {
            None
        };

        dispatch_text_keys(&access.client, access.session_id.as_deref(), text).await?;

        Ok(json!({
            "tab": tab_name,
            "ref": focused_ref,
            "typed_chars": text.chars().count(),
        }))
    }

    /// Clear and fill an interactive `[ref=eN]` or rich-selector textbox/input with `value`.
    pub async fn fill(
        &mut self,
        name: Option<&str>,
        aria_ref: &str,
        value: &str,
        granted_caps: &[CapabilitySpec],
    ) -> Result<Value, BrowserError> {
        let tab_name = normalize_tab_name(name);
        let mut access = self.begin_page_access(&tab_name, granted_caps).await?;
        let (label, x, y) = self
            .resolve_target_point(&tab_name, aria_ref, granted_caps, &mut access)
            .await?;

        // Focus element via left click, clear existing text, then type `value`.
        access
            .client
            .dispatch_left_click(access.session_id.as_deref(), x, y)
            .await?;
        // The click itself can make the page navigate.
        self.check_page_origin(&tab_name, granted_caps, &mut access)
            .await?;

        // The click put the caret somewhere in the old text, so select all of it.
        access
            .client
            .select_all(access.session_id.as_deref())
            .await?;
        dispatch_named_key(&access.client, access.session_id.as_deref(), "Backspace").await?;
        dispatch_text_keys(&access.client, access.session_id.as_deref(), value).await?;

        if let Some(tab) = self.tabs.get_mut(&tab_name) {
            if let Some(entry) = tab.aria_refs.get_mut(&label) {
                entry.value = Some(value.to_owned());
            }
        }

        Ok(json!({
            "tab": tab_name,
            "ref": label,
            "filled_chars": value.chars().count(),
        }))
    }

    /// Press a named keyboard key (`Enter`, `Tab`, `Escape`, `ArrowDown`, etc.) on `tab_name`.
    pub async fn press_key(
        &mut self,
        name: Option<&str>,
        aria_ref: Option<&str>,
        key: &str,
        granted_caps: &[CapabilitySpec],
    ) -> Result<Value, BrowserError> {
        if key.trim().is_empty() {
            return Err(BrowserError::InvalidArgument(
                "`press` requires a non-empty `key` name".to_owned(),
            ));
        }
        let tab_name = normalize_tab_name(name);
        let mut access = self.begin_page_access(&tab_name, granted_caps).await?;
        if let Some(raw_target) = aria_ref {
            let (_, x, y) = self
                .resolve_target_point(&tab_name, raw_target, granted_caps, &mut access)
                .await?;
            access
                .client
                .dispatch_left_click(access.session_id.as_deref(), x, y)
                .await?;
            // The click itself can make the page navigate.
            self.check_page_origin(&tab_name, granted_caps, &mut access)
                .await?;
        }

        let canonical_key =
            dispatch_named_key(&access.client, access.session_id.as_deref(), key.trim()).await?;

        Ok(json!({
            "tab": tab_name,
            "key": canonical_key,
        }))
    }

    /// Evaluate JavaScript in the page (`Runtime.evaluate`) — STRICTLY GATED behind explicit
    /// `BrowserEval` (`SchedulingClass::Exec` + `ApprovalSeverity::High`, `R13`)!
    pub async fn evaluate_js(
        &mut self,
        name: Option<&str>,
        expression: &str,
        granted_caps: &[CapabilitySpec],
    ) -> Result<Value, BrowserError> {
        self.evaluate_js_with_limit(name, expression, MAX_EVAL_RESULT_BYTES, granted_caps)
            .await
    }

    /// Evaluate JavaScript in the page with an explicit result/exception byte ceiling (`CS-37`).
    pub(crate) async fn evaluate_js_with_limit(
        &mut self,
        name: Option<&str>,
        expression: &str,
        max_result_bytes: usize,
        granted_caps: &[CapabilitySpec],
    ) -> Result<Value, BrowserError> {
        // Mandatory security check BEFORE touching CDP or inspecting arguments (`R13`)!
        self.config.policy.authorize_evaluate(granted_caps)?;

        if expression.trim().is_empty() {
            return Err(BrowserError::InvalidArgument(
                "`evaluate` requires a non-empty JavaScript `expression` / `code`".to_owned(),
            ));
        }
        if expression.len() > MAX_EVAL_EXPRESSION_BYTES {
            return Err(BrowserError::InvalidArgument(format!(
                "`evaluate` expression length ({} bytes) exceeds maximum of {MAX_EVAL_EXPRESSION_BYTES} bytes",
                expression.len()
            )));
        }

        let tab_name = normalize_tab_name(name);
        let mut access = self.begin_page_access(&tab_name, granted_caps).await?;
        let eval_res = access
            .client
            .runtime_evaluate(access.session_id.as_deref(), expression, true, true)
            .await?;
        self.check_page_origin(&tab_name, granted_caps, &mut access)
            .await?;

        if let Some(exc) = eval_res.exception_text {
            let limit = max_result_bytes.clamp(64, MAX_EVAL_RESULT_BYTES);
            let message = if exc.len() <= limit {
                format!("Runtime.evaluate threw exception: {exc}")
            } else {
                let kept = exc.floor_char_boundary(limit);
                let omitted = exc.len().saturating_sub(kept);
                format!(
                    "Runtime.evaluate threw exception: {}\n[exception truncated: {omitted} bytes omitted]",
                    exc.get(..kept).unwrap_or_default()
                )
            };
            return Err(BrowserError::CdpProtocol {
                code: None,
                message,
            });
        }

        let authority = classify_browser_action(BrowserActionKind::Evaluate);
        Ok(json!({
            "tab": tab_name,
            "type": eval_res.result.object_type,
            "value": eval_res.result.value,
            "description": eval_res.result.description,
            "scheduling_class": authority.scheduling_class,
            "approval_severity": authority.approval_severity,
        }))
    }

    /// Capture a coordinate-safe (`<= 1280x896`) viewport screenshot via `Page.captureScreenshot`.
    pub async fn capture_screenshot(
        &mut self,
        name: Option<&str>,
        format: Option<&str>,
        granted_caps: &[CapabilitySpec],
    ) -> Result<BrowserScreenshot, BrowserError> {
        self.capture_screenshot_with_options(
            name,
            ScreenshotCaptureOptions {
                format: format.map(str::to_owned),
                ..ScreenshotCaptureOptions::default()
            },
            granted_caps,
        )
        .await
    }

    /// Capture a multimodal screenshot with optional element clip, full-page mode, workspace-confined
    /// file save, and screenshot diffing.
    pub async fn capture_screenshot_with_options(
        &mut self,
        name: Option<&str>,
        options: ScreenshotCaptureOptions,
        granted_caps: &[CapabilitySpec],
    ) -> Result<BrowserScreenshot, BrowserError> {
        let tab_name = normalize_tab_name(name);
        let img_format = match options
            .format
            .as_deref()
            .unwrap_or("png")
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "png" => "png",
            "jpeg" | "jpg" => "jpeg",
            "webp" => "webp",
            other => {
                return Err(BrowserError::InvalidArgument(format!(
                    "unsupported screenshot format `{other}`; expected `png`, `jpeg`, or `webp`"
                )));
            }
        };

        let safe_viewport = {
            let tab = self
                .tabs
                .get_mut(&tab_name)
                .ok_or_else(|| BrowserError::TabNotFound {
                    tab_name: tab_name.clone(),
                })?;
            tab.viewport = tab.viewport.clamp_coordinate_safe();
            tab.viewport
        };

        let mut access = self.begin_page_access(&tab_name, granted_caps).await?;
        access
            .client
            .set_viewport_metrics(
                access.session_id.as_deref(),
                safe_viewport.width,
                safe_viewport.height,
                safe_viewport.scale,
                safe_viewport.is_mobile,
            )
            .await?;

        let clip = if let Some(selector) = options.selector.as_deref() {
            let elem_box = self
                .resolve_selector_box(&tab_name, selector, granted_caps, &mut access)
                .await?;
            Some(ViewportClip {
                x: elem_box.x.max(0.0),
                y: elem_box.y.max(0.0),
                width: elem_box.width.max(1.0),
                height: elem_box.height.max(1.0),
                scale: 1.0,
            })
        } else if options.full_page {
            None
        } else {
            Some(ViewportClip {
                x: 0.0,
                y: 0.0,
                width: f64::from(safe_viewport.width),
                height: f64::from(safe_viewport.height),
                scale: 1.0,
            })
        };

        let b64 = access
            .client
            .page_capture_screenshot_with_options(
                access.session_id.as_deref(),
                img_format,
                clip,
                options.full_page,
                options.quality,
            )
            .await?;
        self.check_page_origin(&tab_name, granted_caps, &mut access)
            .await?;
        let raw_bytes = base64::engine::general_purpose::STANDARD
            .decode(b64.trim())
            .map_err(|error| BrowserError::CdpProtocol {
                code: None,
                message: format!("Page.captureScreenshot returned invalid base64 payload: {error}"),
            })?;

        let media_type = match img_format {
            "jpeg" => "image/jpeg",
            "webp" => "image/webp",
            _ => "image/png",
        };
        let image_ref = ScreenshotImageRef::from_bytes(
            raw_bytes,
            media_type,
            safe_viewport.width,
            safe_viewport.height,
        )?;

        let saved_path = if let Some(save_rel) = options.save_path.as_deref() {
            let root = self.workspace_root()?;
            let written =
                write_confined_bytes(root, save_rel, &image_ref.bytes, options.overwrite)?;
            Some(written.display().to_string())
        } else {
            None
        };

        let diff = if options.diff {
            let scope = options.selector.as_deref().map_or_else(
                || {
                    if options.full_page {
                        "full_page".to_owned()
                    } else {
                        "viewport".to_owned()
                    }
                },
                |sel| format!("selector:{sel}"),
            );
            self.tabs.get_mut(&tab_name).map(|tab| {
                tab.screenshot_diff
                    .record(&scope, &image_ref, options.diff_threshold)
            })
        } else {
            None
        };

        let sha256_hex = image_ref.digest.as_hex().to_owned();
        let coordinate_safe = image_ref.width <= COORDINATE_SAFE_VIEWPORT_WIDTH
            && image_ref.height <= COORDINATE_SAFE_VIEWPORT_HEIGHT;

        Ok(BrowserScreenshot {
            tab_name,
            width: image_ref.width,
            height: image_ref.height,
            coordinate_safe,
            media_type: image_ref.media_type,
            byte_size: image_ref.byte_size,
            sha256_hex,
            blob_ref: image_ref.blob_ref,
            digest: image_ref.digest,
            data_base64: b64,
            bytes: image_ref.bytes,
            saved_path,
            diff,
        })
    }
}
