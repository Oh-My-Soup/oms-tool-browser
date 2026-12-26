//! The workspace files that a `browser` call reads or writes, as capabilities.

use std::path::Path;

use oms_contracts::{
    CapabilitySpec, ConflictFootprint, FsConstraints, RelativeResourcePath, ResourceHandleId,
};
use oms_sdk::SdkError;

use super::input::BrowserToolInput;
use crate::{
    path_confinement::{MAX_CONFINED_WRITE_BYTES, with_forward_slashes},
    policy::BrowserActionKind,
};

/// Published name of the workspace. The host puts its own handle in its place.
const WORKSPACE_ROOT_HANDLE: &str = "workspace-root";

/// Rights to the workspace files that a call names. It does no I/O.
///
/// `downloads_in_workspace` tells whether the browser saves downloads below the workspace. The
/// files of `storage_state` are never there, and need a `SecretUse` right instead.
pub(super) fn file_capabilities(
    input: &BrowserToolInput,
    downloads_in_workspace: bool,
) -> Result<Vec<CapabilitySpec>, SdkError> {
    match input.action {
        BrowserActionKind::Screenshot
        | BrowserActionKind::ScreenshotDiff
        | BrowserActionKind::Har
        | BrowserActionKind::TraceStop => input
            .effective_save_path()
            .map(|path| write_capability(path, u64::try_from(MAX_CONFINED_WRITE_BYTES).ok()))
            .into_iter()
            .collect(),
        BrowserActionKind::Downloads if downloads_in_workspace && input.sets_download_dir() => {
            let folder = input.effective_save_path().unwrap_or_default();
            // The page decides how large a download is.
            Ok(vec![write_capability(folder, None)?])
        }
        BrowserActionKind::UploadFile => input
            .upload_paths()
            .iter()
            .map(|path| read_capability(path))
            .collect(),
        _ => Ok(Vec::new()),
    }
}

fn write_capability(path: &str, max_write_bytes: Option<u64>) -> Result<CapabilitySpec, SdkError> {
    Ok(CapabilitySpec::FsWrite {
        root_handle: ResourceHandleId::new(WORKSPACE_ROOT_HANDLE)?,
        subpath: workspace_subpath(path)?,
        max_write_bytes,
    })
}

fn read_capability(path: &str) -> Result<CapabilitySpec, SdkError> {
    Ok(CapabilitySpec::FsRead {
        root_handle: ResourceHandleId::new(WORKSPACE_ROOT_HANDLE)?,
        subpath: workspace_subpath(path)?,
        constraints: FsConstraints::default(),
    })
}

/// `None` stands for the whole workspace. An absolute path gets that, because finding its place in
/// the workspace takes I/O.
fn workspace_subpath(path: &str) -> Result<Option<RelativeResourcePath>, SdkError> {
    if Path::new(path).is_absolute() {
        return Ok(None);
    }
    RelativeResourcePath::parse(with_forward_slashes(path).as_ref())
        .map(Some)
        .map_err(|error| SdkError::InvalidArgument(format!("invalid file path `{path}`: {error}")))
}

/// Refuse a call that was not granted all of `needed`.
///
/// Like for origins, a call without any grants comes from code that chose the workspace itself.
pub(super) fn authorize_files(
    needed: &[CapabilitySpec],
    granted: &[CapabilitySpec],
) -> Result<(), SdkError> {
    if granted.is_empty() {
        return Ok(());
    }
    let missing = needed
        .iter()
        .find(|needed| !granted.iter().any(|granted| covers(granted, needed)));
    match missing {
        Some(missing) => Err(SdkError::CapabilityDenied(format!(
            "the call was not granted the access to workspace files that it needs: {missing:?}"
        ))),
        None => Ok(()),
    }
}

/// The root handles are not compared: the host renames the only one that this tool asks for.
fn covers(granted: &CapabilitySpec, needed: &CapabilitySpec) -> bool {
    match (granted, needed) {
        (
            CapabilitySpec::FsWrite {
                subpath: granted_path,
                max_write_bytes: granted_bytes,
                ..
            },
            CapabilitySpec::FsWrite {
                subpath: needed_path,
                max_write_bytes: needed_bytes,
                ..
            },
        ) => {
            let enough_bytes = granted_bytes
                .is_none_or(|limit| needed_bytes.is_some_and(|needed| needed <= limit));
            enough_bytes && contains(granted_path.as_ref(), needed_path.as_ref())
        }
        (
            CapabilitySpec::FsRead {
                subpath: granted_path,
                constraints,
                ..
            },
            CapabilitySpec::FsRead {
                subpath: needed_path,
                ..
            },
        ) => {
            // The browser reads the file itself, so nothing here could enforce these limits.
            let unlimited =
                constraints.max_read_bytes.is_none() && constraints.allowed_extensions.is_empty();
            let reaches = granted_path == needed_path
                || (constraints.allow_subdirectories
                    && contains(granted_path.as_ref(), needed_path.as_ref()));
            unlimited && reaches
        }
        _ => false,
    }
}

fn contains(folder: Option<&RelativeResourcePath>, path: Option<&RelativeResourcePath>) -> bool {
    let Some(folder) = folder.filter(|folder| !folder.is_root()) else {
        return true;
    };
    path.and_then(|path| path.as_str().strip_prefix(folder.as_str()))
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// Let a call wait for others that change the same files.
pub(super) fn add_files(footprint: &mut ConflictFootprint, files: Vec<CapabilitySpec>) {
    for file in files {
        match file {
            CapabilitySpec::FsRead { root_handle, .. } => {
                footprint.read_resources.push(root_handle);
            }
            CapabilitySpec::FsWrite { root_handle, .. } => {
                footprint.write_resources.push(root_handle);
            }
            _ => {}
        }
    }
}
