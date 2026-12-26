//! Browser action classification and capability authority (RFC-0001 §4.3, R6).

use oms_contracts::{ApprovalSeverity, SchedulingClass};
use serde::{Deserialize, Serialize};

/// Opaque resource handle required in `CapabilitySpec::ProcessSpawn` to unlock `evaluate`.
pub const BROWSER_EVAL_CAPABILITY_HANDLE: &str = "browser-eval";

/// Opaque resource handle representing standard browser navigation/interaction (`open`, `navigate`, `snapshot`, `click`, etc.).
pub const BROWSER_NAV_CAPABILITY_HANDLE: &str = "browser-navigate";

/// Opaque secret handle required in `CapabilitySpec::SecretUse` to export raw session credentials
/// (`storage_state`), keeping raw cookie and web-storage secrets isolated behind explicit high-risk authority.
pub const BROWSER_STORAGE_STATE_SECRET_HANDLE: &str = "browser-storage-state";

/// Operation identifier paired with [`BROWSER_STORAGE_STATE_SECRET_HANDLE`] in `CapabilitySpec::SecretUse`
/// for exporting raw session credentials.
pub const BROWSER_STORAGE_STATE_EXPORT_OPERATION: &str = "storage_state_export";

/// Operation identifier paired with [`BROWSER_STORAGE_STATE_SECRET_HANDLE`] in `CapabilitySpec::SecretUse`
/// for importing raw session credentials.
pub const BROWSER_STORAGE_STATE_IMPORT_OPERATION: &str = "storage_state_import";

/// High-level browser action discriminator used for scheduling and approval classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BrowserActionKind {
    Open,
    Navigate,
    Snapshot,
    SnapshotDiff,
    Click,
    Hover,
    Drag,
    Scroll,
    Type,
    Fill,
    Press,
    SelectOption,
    SetChecked,
    UploadFile,
    WaitForSelector,
    WaitForText,
    Evaluate,
    Screenshot,
    ScreenshotDiff,
    Console,
    Network,
    Har,
    Cookies,
    StorageState,
    Downloads,
    Dialog,
    Emulate,
    TraceStart,
    TraceStop,
    A11yAudit,
    Tabs,
    Mode,
    Close,
}

/// Authority classification for a single browser action (RFC-0001 §4.3, R6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserActionAuthority {
    pub scheduling_class: SchedulingClass,
    pub approval_severity: ApprovalSeverity,
    pub requires_browser_eval: bool,
}

/// Classify a [`BrowserActionKind`] into its OMS [`SchedulingClass`], [`ApprovalSeverity`],
/// and whether it requires explicit `BrowserEval` authorization.
pub fn classify_browser_action(action: BrowserActionKind) -> BrowserActionAuthority {
    match action {
        BrowserActionKind::Snapshot
        | BrowserActionKind::SnapshotDiff
        | BrowserActionKind::Screenshot
        | BrowserActionKind::ScreenshotDiff
        | BrowserActionKind::WaitForSelector
        | BrowserActionKind::WaitForText
        | BrowserActionKind::Console
        | BrowserActionKind::Network
        | BrowserActionKind::Har
        | BrowserActionKind::A11yAudit
        | BrowserActionKind::Tabs => BrowserActionAuthority {
            scheduling_class: SchedulingClass::Read,
            approval_severity: ApprovalSeverity::Low,
            requires_browser_eval: false,
        },
        BrowserActionKind::Open
        | BrowserActionKind::Navigate
        | BrowserActionKind::Click
        | BrowserActionKind::Hover
        | BrowserActionKind::Drag
        | BrowserActionKind::Scroll
        | BrowserActionKind::Type
        | BrowserActionKind::Fill
        | BrowserActionKind::Press
        | BrowserActionKind::SelectOption
        | BrowserActionKind::SetChecked
        | BrowserActionKind::Cookies
        | BrowserActionKind::Downloads
        | BrowserActionKind::Dialog
        | BrowserActionKind::Emulate
        | BrowserActionKind::TraceStart
        | BrowserActionKind::TraceStop
        | BrowserActionKind::Mode
        | BrowserActionKind::Close => BrowserActionAuthority {
            scheduling_class: SchedulingClass::Write,
            approval_severity: ApprovalSeverity::Medium,
            requires_browser_eval: false,
        },
        BrowserActionKind::UploadFile | BrowserActionKind::StorageState => BrowserActionAuthority {
            scheduling_class: SchedulingClass::Write,
            approval_severity: ApprovalSeverity::High,
            requires_browser_eval: false,
        },
        BrowserActionKind::Evaluate => BrowserActionAuthority {
            scheduling_class: SchedulingClass::Exec,
            approval_severity: ApprovalSeverity::High,
            requires_browser_eval: true,
        },
    }
}

/// Explicit browser capability flags for in-process callers and policy evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BrowserCapability {
    /// Read/navigation/DOM-interaction without arbitrary page script evaluation.
    BrowserNavigate,
    /// Arbitrary page JavaScript evaluation (`Runtime.evaluate`), gated behind `SchedulingClass::Exec` + `ApprovalSeverity::High`.
    BrowserEval,
    /// Raw browser session credential export (`storage_state`), gated behind explicit `SecretUse` authority + `ApprovalSeverity::High`.
    BrowserStorageStateExport,
    /// Raw browser session credential import (`storage_state`), gated behind explicit `SecretUse` authority + `ApprovalSeverity::High`.
    BrowserStorageStateImport,
}
