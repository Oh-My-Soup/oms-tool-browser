//! What a call does with the page of a tab: read it, click, type, run a script or take a screenshot.

use base64::Engine as _;
use oms_contracts::CapabilitySpec;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::BrowserSupervisor;
use crate::{
    aria::{
        AriaRefTarget, AriaSnapshotOptions, CompiledAriaSnapshot, compile_aria_snapshot,
        parse_aria_ref_selector,
    },
    browser::{
        key_input::{dispatch_named_key, dispatch_text_keys},
        tab::{PageAccess, normalize_tab_name},
        viewport::{
            COORDINATE_SAFE_VIEWPORT_HEIGHT, COORDINATE_SAFE_VIEWPORT_WIDTH,
            validate_viewport_point,
        },
    },
    cdp::ViewportClip,
    error::BrowserError,
    policy::{BrowserActionKind, classify_browser_action},
};

/// Result returned by [`BrowserSupervisor::capture_screenshot`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BrowserScreenshot {
    pub tab_name: String,
    pub width: u32,
    pub height: u32,
    pub coordinate_safe: bool,
    pub media_type: String,
    pub byte_size: usize,
    pub sha256_hex: String,
    pub data_base64: String,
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
    async fn resolve_ref_click_point(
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

    /// Click an element by `[ref=eN]` handle OR explicit `(x, y)` viewport coordinates.
    pub async fn click(
        &mut self,
        name: Option<&str>,
        aria_ref: Option<&str>,
        coords: Option<(f64, f64)>,
        granted_caps: &[CapabilitySpec],
    ) -> Result<Value, BrowserError> {
        let tab_name = normalize_tab_name(name);

        match (aria_ref, coords) {
            (Some(raw_ref), _) => {
                let mut access = self.begin_page_access(&tab_name, granted_caps).await?;
                let (target, x, y) = self
                    .resolve_ref_click_point(&tab_name, raw_ref, granted_caps, &mut access)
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
                "`click` requires either `ref` (e.g. `\"e1\"`) or `x` and `y` coordinates"
                    .to_owned(),
            )),
        }
    }

    /// Type text into the active element (or click `aria_ref` first to focus it).
    pub async fn type_text(
        &mut self,
        name: Option<&str>,
        aria_ref: Option<&str>,
        text: &str,
        granted_caps: &[CapabilitySpec],
    ) -> Result<Value, BrowserError> {
        let tab_name = normalize_tab_name(name);
        let mut access = self.begin_page_access(&tab_name, granted_caps).await?;
        let focused_ref = if let Some(raw_ref) = aria_ref {
            let (target, x, y) = self
                .resolve_ref_click_point(&tab_name, raw_ref, granted_caps, &mut access)
                .await?;
            access
                .client
                .dispatch_left_click(access.session_id.as_deref(), x, y)
                .await?;
            // The click itself can make the page navigate.
            self.check_page_origin(&tab_name, granted_caps, &mut access)
                .await?;
            Some(target.aria_ref)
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

    /// Clear and fill an interactive `[ref=eN]` textbox/input with `value`.
    pub async fn fill(
        &mut self,
        name: Option<&str>,
        aria_ref: &str,
        value: &str,
        granted_caps: &[CapabilitySpec],
    ) -> Result<Value, BrowserError> {
        let tab_name = normalize_tab_name(name);
        let mut access = self.begin_page_access(&tab_name, granted_caps).await?;
        let (target, x, y) = self
            .resolve_ref_click_point(&tab_name, aria_ref, granted_caps, &mut access)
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
            if let Some(entry) = tab.aria_refs.get_mut(&target.aria_ref) {
                entry.value = Some(value.to_owned());
            }
        }

        Ok(json!({
            "tab": tab_name,
            "ref": target.aria_ref,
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
        if let Some(raw_ref) = aria_ref {
            let (_, x, y) = self
                .resolve_ref_click_point(&tab_name, raw_ref, granted_caps, &mut access)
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
    /// `BrowserEval` (`SchedulingClass::Exec` + `ApprovalSeverity::High`)!
    pub async fn evaluate_js(
        &mut self,
        name: Option<&str>,
        expression: &str,
        granted_caps: &[CapabilitySpec],
    ) -> Result<Value, BrowserError> {
        // Mandatory security check BEFORE touching CDP!
        self.config.policy.authorize_evaluate(granted_caps)?;

        if expression.trim().is_empty() {
            return Err(BrowserError::InvalidArgument(
                "`evaluate` requires a non-empty JavaScript `expression` / `code`".to_owned(),
            ));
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
            return Err(BrowserError::CdpProtocol {
                code: None,
                message: format!("Runtime.evaluate threw exception: {exc}"),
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
        let tab_name = normalize_tab_name(name);
        let img_format = match format.unwrap_or("png").trim().to_ascii_lowercase().as_str() {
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

        let clip = ViewportClip {
            x: 0.0,
            y: 0.0,
            width: f64::from(safe_viewport.width),
            height: f64::from(safe_viewport.height),
            scale: 1.0,
        };
        let b64 = access
            .client
            .page_capture_screenshot(access.session_id.as_deref(), img_format, Some(clip))
            .await?;
        self.check_page_origin(&tab_name, granted_caps, &mut access)
            .await?;
        let raw_bytes = base64::engine::general_purpose::STANDARD
            .decode(b64.trim())
            .map_err(|error| BrowserError::CdpProtocol {
                code: None,
                message: format!("Page.captureScreenshot returned invalid base64 payload: {error}"),
            })?;

        let mut hasher = Sha256::new();
        hasher.update(&raw_bytes);
        let digest_bytes = hasher.finalize();
        let sha256_hex = hex_encode(&digest_bytes);

        let media_type = match img_format {
            "jpeg" => "image/jpeg",
            "webp" => "image/webp",
            _ => "image/png",
        }
        .to_owned();

        Ok(BrowserScreenshot {
            tab_name,
            width: safe_viewport.width,
            height: safe_viewport.height,
            coordinate_safe: safe_viewport.width <= COORDINATE_SAFE_VIEWPORT_WIDTH
                && safe_viewport.height <= COORDINATE_SAFE_VIEWPORT_HEIGHT,
            media_type,
            byte_size: raw_bytes.len(),
            sha256_hex,
            data_base64: b64,
        })
    }
}

#[expect(
    clippy::indexing_slicing,
    reason = "both indices are nibbles below 16 and HEX has 16 entries"
)]
fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[usize::from(byte >> 4)] as char);
        out.push(HEX[usize::from(byte & 0x0f)] as char);
    }
    out
}
