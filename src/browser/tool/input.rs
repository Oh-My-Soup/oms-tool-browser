//! Input DTO and JSON schema for [`BrowserTool`](super::BrowserTool).

use oms_sdk::SdkError;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
    browser::{
        config::BrowserMode,
        supervisor::{SelectOptionCriteria, WaitSelectorState},
        viewport::{
            BrowserViewport, COORDINATE_SAFE_VIEWPORT_HEIGHT, COORDINATE_SAFE_VIEWPORT_WIDTH,
            MAX_VIEWPORT_SCALE,
        },
    },
    emulation::GeolocationOverride,
    policy::BrowserActionKind,
    storage::{BrowserCookie, BrowserStorageState},
    telemetry::{ConsoleLevel, DialogPolicy},
};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct BrowserToolInput {
    pub(super) action: BrowserActionKind,
    #[serde(default)]
    pub(super) name: Option<String>,
    #[serde(default)]
    pub(super) url: Option<String>,
    #[serde(default)]
    pub(super) urls: Option<Vec<String>>,
    #[serde(default)]
    pub(super) cdp_ws_url: Option<String>,
    #[serde(default)]
    pub(super) viewport: Option<BrowserViewport>,
    #[serde(rename = "ref", default)]
    pub(super) aria_ref: Option<String>,
    #[serde(default)]
    pub(super) selector: Option<String>,
    #[serde(default)]
    pub(super) from_selector: Option<String>,
    #[serde(default)]
    pub(super) to_selector: Option<String>,
    #[serde(default)]
    pub(super) x: Option<f64>,
    #[serde(default)]
    pub(super) y: Option<f64>,
    #[serde(default)]
    pub(super) from_x: Option<f64>,
    #[serde(default)]
    pub(super) from_y: Option<f64>,
    #[serde(default)]
    pub(super) to_x: Option<f64>,
    #[serde(default)]
    pub(super) to_y: Option<f64>,
    #[serde(default)]
    pub(super) steps: Option<u8>,
    #[serde(default)]
    pub(super) delta_x: Option<f64>,
    #[serde(default)]
    pub(super) delta_y: Option<f64>,
    #[serde(default)]
    pub(super) text: Option<String>,
    #[serde(default)]
    pub(super) value: Option<String>,
    #[serde(default)]
    pub(super) values: Option<Vec<String>>,
    #[serde(default)]
    pub(super) label: Option<String>,
    #[serde(default)]
    pub(super) index: Option<usize>,
    #[serde(default)]
    pub(super) checked: Option<bool>,
    #[serde(default)]
    pub(super) files: Option<Vec<String>>,
    #[serde(default)]
    pub(super) path: Option<String>,
    #[serde(default)]
    pub(super) save_path: Option<String>,
    #[serde(default)]
    pub(super) overwrite: Option<bool>,
    #[serde(default)]
    pub(super) key: Option<String>,
    #[serde(default)]
    pub(super) expression: Option<String>,
    #[serde(default)]
    pub(super) code: Option<String>,
    #[serde(default)]
    pub(super) format: Option<String>,
    #[serde(default)]
    pub(super) full_page: Option<bool>,
    #[serde(default)]
    pub(super) quality: Option<u8>,
    #[serde(default)]
    pub(super) diff: Option<bool>,
    #[serde(default)]
    pub(super) diff_threshold: Option<f64>,
    #[serde(default)]
    pub(super) mode: Option<BrowserMode>,
    #[serde(default)]
    pub(super) all: Option<bool>,
    #[serde(default)]
    pub(super) interactive_only: Option<bool>,
    #[serde(default)]
    pub(super) compact: Option<bool>,
    #[serde(default)]
    pub(super) max_depth: Option<usize>,
    #[serde(default)]
    pub(super) state: Option<WaitSelectorState>,
    #[serde(default)]
    pub(super) exact: Option<bool>,
    #[serde(default)]
    pub(super) timeout_ms: Option<u64>,
    #[serde(default)]
    pub(super) level: Option<ConsoleLevel>,
    #[serde(default)]
    pub(super) since_seq: Option<u64>,
    #[serde(default)]
    pub(super) limit: Option<usize>,
    #[serde(default)]
    pub(super) clear: Option<bool>,
    #[serde(default)]
    pub(super) filter: Option<String>,
    #[serde(default)]
    pub(super) method: Option<String>,
    #[serde(default)]
    pub(super) resource_type: Option<String>,
    #[serde(default)]
    pub(super) status: Option<u16>,
    #[serde(default)]
    pub(super) operation: Option<String>,
    #[serde(default)]
    pub(super) cookies: Option<Vec<BrowserCookie>>,
    #[serde(default)]
    pub(super) cookie_names: Option<Vec<String>>,
    #[serde(default)]
    pub(super) storage_state: Option<BrowserStorageState>,
    #[serde(default)]
    pub(super) accept: Option<bool>,
    #[serde(default)]
    pub(super) prompt_text: Option<String>,
    #[serde(default)]
    pub(super) dialog_policy: Option<DialogPolicy>,
    #[serde(default)]
    pub(super) clear_dialog_policy: Option<bool>,
    #[serde(default)]
    pub(super) device: Option<String>,
    #[serde(default)]
    pub(super) user_agent: Option<String>,
    #[serde(default)]
    pub(super) geolocation: Option<GeolocationOverride>,
    #[serde(default)]
    pub(super) clear_geolocation: Option<bool>,
    #[serde(default)]
    pub(super) timezone_id: Option<String>,
    #[serde(default)]
    pub(super) locale: Option<String>,
    #[serde(default)]
    pub(super) color_scheme: Option<String>,
    #[serde(default)]
    pub(super) reduced_motion: Option<bool>,
    #[serde(default)]
    pub(super) offline: Option<bool>,
    #[serde(default)]
    pub(super) categories: Option<Vec<String>>,
    #[serde(default)]
    pub(super) screenshots: Option<bool>,
    #[serde(default)]
    pub(super) rules: Option<Vec<String>>,
}

impl BrowserToolInput {
    pub(super) fn target_selector(&self) -> Option<&str> {
        self.selector.as_deref().or(self.aria_ref.as_deref())
    }

    pub(super) fn effective_save_path(&self) -> Option<&str> {
        self.save_path.as_deref().or(self.path.as_deref())
    }

    /// The local files of `upload_file`.
    pub(super) fn upload_paths(&self) -> &[String] {
        match (&self.files, &self.path) {
            (Some(list), _) => list,
            (None, Some(single)) => std::slice::from_ref(single),
            (None, None) => &[],
        }
    }

    /// The operation of `downloads`. A path without one means `set_dir`.
    pub(super) fn downloads_operation(&self) -> String {
        let default = if self.effective_save_path().is_some() {
            "set_dir"
        } else {
            "list"
        };
        self.operation
            .as_deref()
            .unwrap_or(default)
            .trim()
            .to_ascii_lowercase()
    }

    pub(super) fn sets_download_dir(&self) -> bool {
        matches!(self.downloads_operation().as_str(), "set_dir" | "configure")
    }

    pub(super) fn select_option_criteria(&self) -> SelectOptionCriteria {
        SelectOptionCriteria {
            value: self.value.clone(),
            label: self.label.clone(),
            index: self.index,
            values: self.values.clone(),
        }
    }
}

pub(super) fn parse_browser_input(arguments: &Value) -> Result<BrowserToolInput, SdkError> {
    BrowserToolInput::deserialize(arguments).map_err(|error| {
        SdkError::InvalidArgument(format!("invalid browser tool arguments: {error}"))
    })
}

pub(super) fn browser_tool_input_schema() -> Value {
    let mut properties = serde_json::Map::new();
    let entries: [(&str, Value); 66] = [
        (
            "action",
            json!({
                "type": "string",
                "enum": [
                    "open", "navigate", "snapshot", "snapshot_diff", "click", "hover", "drag",
                    "scroll", "type", "fill", "press", "select_option", "set_checked",
                    "upload_file", "wait_for_selector", "wait_for_text", "evaluate",
                    "screenshot", "screenshot_diff", "console", "network", "har", "cookies",
                    "storage_state", "downloads", "dialog", "emulate", "trace_start",
                    "trace_stop", "a11y_audit", "tabs", "mode", "close"
                ]
            }),
        ),
        (
            "name",
            json!({ "type": "string", "description": "Managed tab identifier (default 'main')." }),
        ),
        (
            "url",
            json!({ "type": "string", "description": "Target HTTP(S) URL for `open` or `navigate`." }),
        ),
        (
            "urls",
            json!({ "type": "array", "items": { "type": "string" } }),
        ),
        (
            "cdp_ws_url",
            json!({ "type": "string", "description": "Optional loopback CDP relay WebSocket URL." }),
        ),
        (
            "viewport",
            json!({
                "type": "object",
                "properties": {
                    "width": { "type": "integer", "minimum": 1, "maximum": COORDINATE_SAFE_VIEWPORT_WIDTH },
                    "height": { "type": "integer", "minimum": 1, "maximum": COORDINATE_SAFE_VIEWPORT_HEIGHT },
                    "scale": { "type": "number", "exclusiveMinimum": 0, "maximum": MAX_VIEWPORT_SCALE },
                    "is_mobile": { "type": "boolean" }
                },
                "required": ["width", "height"]
            }),
        ),
        (
            "ref",
            json!({ "type": "string", "description": "Deterministic ARIA element handle from `snapshot` (e.g. 'e1')." }),
        ),
        (
            "selector",
            json!({ "type": "string", "description": "Rich selector: ARIA ref, CSS, `role=...`, `text=...`, or iframe chain `iframe >> target`." }),
        ),
        ("from_selector", json!({ "type": "string" })),
        ("to_selector", json!({ "type": "string" })),
        ("x", json!({ "type": "number" })),
        ("y", json!({ "type": "number" })),
        ("from_x", json!({ "type": "number" })),
        ("from_y", json!({ "type": "number" })),
        ("to_x", json!({ "type": "number" })),
        ("to_y", json!({ "type": "number" })),
        (
            "steps",
            json!({ "type": "integer", "minimum": 1, "maximum": 50 }),
        ),
        ("delta_x", json!({ "type": "number" })),
        ("delta_y", json!({ "type": "number" })),
        ("text", json!({ "type": "string" })),
        ("value", json!({ "type": "string" })),
        (
            "values",
            json!({ "type": "array", "items": { "type": "string" } }),
        ),
        ("label", json!({ "type": "string" })),
        ("index", json!({ "type": "integer", "minimum": 0 })),
        ("checked", json!({ "type": "boolean" })),
        (
            "files",
            json!({ "type": "array", "items": { "type": "string" } }),
        ),
        (
            "path",
            json!({ "type": "string", "description": "Workspace-confined path for file upload, screenshot save, HAR/trace export, or download dir (or private storage_state_dir path for storage_state)." }),
        ),
        (
            "save_path",
            json!({ "type": "string", "description": "Alias of `path` for confined output save (private storage_state_dir for storage_state)." }),
        ),
        ("key", json!({ "type": "string" })),
        ("expression", json!({ "type": "string" })),
        ("code", json!({ "type": "string" })),
        (
            "format",
            json!({ "type": "string", "enum": ["png", "jpeg", "webp"] }),
        ),
        ("full_page", json!({ "type": "boolean" })),
        (
            "quality",
            json!({ "type": "integer", "minimum": 1, "maximum": 100 }),
        ),
        ("diff", json!({ "type": "boolean" })),
        (
            "diff_threshold",
            json!({ "type": "number", "minimum": 0, "maximum": 1 }),
        ),
        (
            "mode",
            json!({ "type": "string", "enum": ["headless", "visible"] }),
        ),
        ("all", json!({ "type": "boolean" })),
        ("interactive_only", json!({ "type": "boolean" })),
        ("compact", json!({ "type": "boolean" })),
        ("max_depth", json!({ "type": "integer", "minimum": 0 })),
        (
            "state",
            json!({ "type": "string", "enum": ["attached", "visible", "hidden", "detached"] }),
        ),
        ("exact", json!({ "type": "boolean" })),
        (
            "timeout_ms",
            json!({ "type": "integer", "minimum": 50, "maximum": 30000 }),
        ),
        (
            "level",
            json!({ "type": "string", "enum": ["log", "info", "warn", "error", "debug", "page_error"] }),
        ),
        ("since_seq", json!({ "type": "integer", "minimum": 0 })),
        ("limit", json!({ "type": "integer", "minimum": 0 })),
        ("clear", json!({ "type": "boolean" })),
        ("filter", json!({ "type": "string" })),
        ("method", json!({ "type": "string" })),
        ("resource_type", json!({ "type": "string" })),
        (
            "status",
            json!({ "type": "integer", "minimum": 100, "maximum": 599 }),
        ),
        ("operation", json!({ "type": "string" })),
        (
            "cookies",
            json!({ "type": "array", "items": { "type": "object" } }),
        ),
        (
            "cookie_names",
            json!({ "type": "array", "items": { "type": "string" } }),
        ),
        ("storage_state", json!({ "type": "object" })),
        ("accept", json!({ "type": "boolean" })),
        ("prompt_text", json!({ "type": "string" })),
        (
            "dialog_policy",
            json!({ "type": "string", "enum": ["accept", "dismiss"] }),
        ),
        ("clear_dialog_policy", json!({ "type": "boolean" })),
        ("device", json!({ "type": "string" })),
        ("user_agent", json!({ "type": "string" })),
        ("geolocation", json!({ "type": "object" })),
        ("clear_geolocation", json!({ "type": "boolean" })),
        ("timezone_id", json!({ "type": "string" })),
        ("locale", json!({ "type": "string" })),
    ];
    for (key, schema) in entries {
        properties.insert(key.to_owned(), schema);
    }
    for (key, schema) in [
        (
            "color_scheme",
            json!({ "type": "string", "enum": ["dark", "light", "no-preference"] }),
        ),
        ("reduced_motion", json!({ "type": "boolean" })),
        ("offline", json!({ "type": "boolean" })),
        (
            "categories",
            json!({ "type": "array", "items": { "type": "string" } }),
        ),
        ("screenshots", json!({ "type": "boolean" })),
        (
            "rules",
            json!({ "type": "array", "items": { "type": "string" } }),
        ),
        (
            "overwrite",
            json!({ "type": "boolean", "description": "Replace an existing file when saving a screenshot, HAR or trace (default false)." }),
        ),
    ] {
        properties.insert(key.to_owned(), schema);
    }

    json!({
        "type": "object",
        "additionalProperties": false,
        "properties": Value::Object(properties),
        "required": ["action"]
    })
}
