//! Workspace and download path confinement (RFC-0002 `CS-19`, `CS-34`, `CS-37`).
//!
//! Ensures file uploads, screenshot saves, HAR/trace/storage exports, storage imports, and
//! browser download directories stay strictly inside an explicitly configured root directory and
//! cannot escape via `..`, absolute paths outside the root, Windows alternate data streams (`:`),
//! trailing dots/spaces, reserved Windows device names, reserved metadata directories (`.git`,
//! `.oms`, `.oms-*`), or symlinks.
//!
//! # RFC-0002 `CS-19` Justification
//! All regular-file reads and atomic writes route through [`oms_platform_fs_safe::ConfinedRoot`]
//! (`openat2`/`O_NOFOLLOW`/`NtCreateFile`), and all path containment checks route through
//! [`oms_platform_fs_safe::WorkspaceBoundary`]. Direct OS path resolution is required only
//! because Chromium's CDP (`DOM.setFileInputFiles`, `Browser.setDownloadBehavior`) accepts OS
//! filesystem paths rather than OMS host capability handles (RFC-0002 §4.4.2). The
//! `std::fs::create_dir` call in [`resolve_confined_directory`] creates one validated portable
//! segment at a time beneath a [`ConfinedRoot`]-verified parent and immediately re-verifies the
//! created entry via [`ConfinedRoot::stat_entry`], because `ConfinedRoot` does not currently
//! expose a public directory-creation helper. `create_private_directory` creates only a root that
//! the host configured, before anything is resolved below it.

use std::{
    borrow::Cow,
    env, fs, io,
    path::{Path, PathBuf},
};

use oms_contracts::RelativeResourcePath;
use oms_platform_fs_safe::{
    ConfinedRoot, EntryKind, FsSafeError, WorkspaceBoundary, is_reserved_metadata_component,
    names::is_portable_name, slash_text, validate_relative_path,
};

use crate::error::BrowserError;

/// Maximum number of local files accepted by a single `upload_file` call (`CS-37`).
pub const MAX_UPLOAD_FILES: usize = 32;

/// Hard upper bound on bytes written by browser artifact/export saves (`CS-37`).
pub const MAX_CONFINED_WRITE_BYTES: usize = 64 * 1024 * 1024;

/// Maximum sanitized download filename byte length.
pub const MAX_DOWNLOAD_FILENAME_LEN: usize = 200;

fn make_absolute_root(root: &Path) -> Result<PathBuf, BrowserError> {
    if root.is_absolute() {
        Ok(root.to_path_buf())
    } else {
        env::current_dir()
            .map(|cwd| cwd.join(root))
            .map_err(|error| {
                BrowserError::InvalidArgument(format!(
                    "confinement root `{}` could not be resolved against cwd: {error}",
                    root.display()
                ))
            })
    }
}

/// Create a root that the host configured, readable only for the owner on Unix. An existing one
/// stays as it is, and the caller still has to check it.
pub(crate) fn create_private_directory(root: &Path) -> Result<(), BrowserError> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;

        builder.mode(0o700);
    }
    builder.create(root).map_err(|error| {
        BrowserError::InvalidArgument(format!(
            "failed creating private directory `{}`: {error}",
            root.display()
        ))
    })
}

/// `raw_path` with the separator of relative resource paths, which Windows also accepts.
pub(crate) fn with_forward_slashes(raw_path: &str) -> Cow<'_, str> {
    if cfg!(windows) {
        Cow::Owned(raw_path.replace('\\', "/"))
    } else {
        Cow::Borrowed(raw_path)
    }
}

fn join_relative_segments(canonical_root: &Path, rel_str: &str) -> PathBuf {
    let mut joined = canonical_root.to_path_buf();
    for segment in rel_str.split('/').filter(|seg| !seg.is_empty()) {
        joined.push(segment);
    }
    joined
}

fn validate_confined_relative_str(
    rel_str: &str,
    original_raw: &str,
) -> Result<String, BrowserError> {
    let relative = RelativeResourcePath::parse(rel_str).map_err(|error| {
        BrowserError::InvalidArgument(format!(
            "invalid confined relative path `{original_raw}`: {error}"
        ))
    })?;
    let components = validate_relative_path(relative.as_str()).map_err(|error| {
        BrowserError::InvalidArgument(format!(
            "invalid confined relative path `{original_raw}`: {error}"
        ))
    })?;
    for component in &components {
        if !is_portable_name(component) {
            return Err(BrowserError::InvalidArgument(format!(
                "path `{original_raw}` contains forbidden non-portable or ADS component `{component}`"
            )));
        }
    }
    Ok(relative.as_str().to_owned())
}

fn reject_reserved_metadata_components(rel_str: &str, raw_path: &str) -> Result<(), BrowserError> {
    if rel_str
        .split('/')
        .filter(|seg| !seg.is_empty())
        .any(is_reserved_metadata_component)
    {
        return Err(BrowserError::InvalidArgument(format!(
            "path `{raw_path}` targets a reserved metadata directory"
        )));
    }
    Ok(())
}

/// Canonicalize a configured confinement root directory, failing closed if missing, a symlink,
/// or not a directory.
pub fn canonicalize_confinement_root(root: &Path) -> Result<PathBuf, BrowserError> {
    let abs_root = make_absolute_root(root)?;
    let boundary = WorkspaceBoundary::new(&abs_root).map_err(|error| {
        BrowserError::InvalidArgument(format!(
            "confinement root `{}` is invalid: {error}",
            root.display()
        ))
    })?;
    let canonical = boundary
        .canonical_root()
        .ok_or_else(|| {
            BrowserError::InvalidArgument(format!(
                "confinement root `{}` is unavailable",
                root.display()
            ))
        })?
        .into_owned();
    let _ = ConfinedRoot::open(&canonical).map_err(|error| {
        BrowserError::InvalidArgument(format!(
            "confinement root `{}` is not an accessible directory: {error}",
            root.display()
        ))
    })?;
    Ok(canonical)
}

/// Resolve a caller-supplied relative or absolute path strictly inside `root`, returning
/// `(canonical_root, validated_slash_relative_path)`.
///
/// Rejects control characters, traversal (`..`), escapes outside `root`, symlinks escaping `root`,
/// Windows alternate data streams (`:`), trailing dots/spaces, and reserved Windows device names
/// identically for both relative and absolute paths across all platforms (`CS-34`).
fn resolve_confined_relative(
    root: &Path,
    raw_path: &str,
    allow_root: bool,
) -> Result<(PathBuf, String), BrowserError> {
    let abs_root = make_absolute_root(root)?;
    let boundary = WorkspaceBoundary::new(&abs_root).map_err(|error| {
        BrowserError::InvalidArgument(format!(
            "confinement root `{}` is invalid: {error}",
            root.display()
        ))
    })?;
    let canonical_root = canonicalize_confinement_root(root)?;

    if raw_path.is_empty() {
        return if allow_root {
            Ok((canonical_root, String::new()))
        } else {
            Err(BrowserError::InvalidArgument(
                "file path must not be empty".to_owned(),
            ))
        };
    }
    if raw_path.trim().is_empty() {
        return Err(BrowserError::InvalidArgument(
            "file path must not be whitespace-only".to_owned(),
        ));
    }
    if raw_path.bytes().any(|byte| byte < 0x20 || byte == 0x7F) {
        return Err(BrowserError::InvalidArgument(
            "file path must not contain NUL or control characters".to_owned(),
        ));
    }
    if raw_path.starts_with('~') {
        return Err(BrowserError::InvalidArgument(
            "home-directory paths are outside confined workspace root".to_owned(),
        ));
    }

    let as_path = Path::new(raw_path);
    if as_path.is_absolute() {
        let contained = boundary.resolve(as_path).map_err(|error| {
            BrowserError::InvalidArgument(format!(
                "path `{raw_path}` escapes or violates confined workspace root: {error}"
            ))
        })?;
        let rel_str = slash_text(&contained.relative).ok_or_else(|| {
            BrowserError::InvalidArgument(format!(
                "path `{raw_path}` is not valid UTF-8 inside confined workspace root"
            ))
        })?;
        if rel_str.is_empty() {
            return if allow_root {
                Ok((canonical_root, String::new()))
            } else {
                Err(BrowserError::InvalidArgument(
                    "file path must name a file inside the workspace root".to_owned(),
                ))
            };
        }
        let validated = validate_confined_relative_str(&rel_str, raw_path)?;
        return Ok((canonical_root, validated));
    }

    let validated = validate_confined_relative_str(&with_forward_slashes(raw_path), raw_path)?;
    if validated.is_empty() && !allow_root {
        return Err(BrowserError::InvalidArgument(
            "file path must name a file inside the workspace root".to_owned(),
        ));
    }
    Ok((canonical_root, validated))
}

/// Resolve an existing regular file strictly inside `workspace_root` (for `upload_file`).
///
/// Uses [`ConfinedRoot::open_file_readonly`] (`openat2`/`O_NOFOLLOW`/`NtCreateFile`) to fail
/// closed on traversal, ADS/trailing-dot/space names, missing files, directories, FIFOs, and
/// symlinks (`CS-19`, `CS-34`).
pub fn resolve_confined_existing_file(
    workspace_root: &Path,
    raw_path: &str,
) -> Result<PathBuf, BrowserError> {
    let (canonical_root, rel_str) = resolve_confined_relative(workspace_root, raw_path, false)?;
    let confined = ConfinedRoot::open(&canonical_root).map_err(|error| {
        BrowserError::InvalidArgument(format!(
            "confinement root `{}` is unavailable: {error}",
            workspace_root.display()
        ))
    })?;
    let _verified_file = confined.open_file_readonly(&rel_str).map_err(|error| {
        BrowserError::InvalidArgument(format!(
            "confined file `{raw_path}` cannot be accessed: {error}"
        ))
    })?;
    Ok(join_relative_segments(&canonical_root, &rel_str))
}

/// Read a confined regular file inside `workspace_root` with a strict byte cap via
/// [`ConfinedRoot::read_file_bounded`] (`CS-19`, `CS-34`, `CS-37`).
///
/// Fails closed BEFORE returning if the file exceeds `max_bytes`, is a symlink, or is not a
/// regular file.
pub fn read_confined_bytes_bounded(
    workspace_root: &Path,
    raw_path: &str,
    max_bytes: usize,
) -> Result<Vec<u8>, BrowserError> {
    let (canonical_root, rel_str) = resolve_confined_relative(workspace_root, raw_path, false)?;
    let confined = ConfinedRoot::open(&canonical_root).map_err(|error| {
        BrowserError::InvalidArgument(format!(
            "confinement root `{}` is unavailable: {error}",
            workspace_root.display()
        ))
    })?;
    let bounded = confined
        .read_file_bounded(&rel_str, max_bytes)
        .map_err(|error| {
            BrowserError::InvalidArgument(format!(
                "failed reading confined file `{raw_path}`: {error}"
            ))
        })?;
    if bounded.truncated {
        return Err(BrowserError::InvalidArgument(format!(
            "confined file `{raw_path}` ({} bytes) exceeds maximum allowed size of {max_bytes} bytes",
            bounded.total_size_bytes
        )));
    }
    Ok(bounded.bytes)
}

/// Resolve a list of upload file paths strictly inside `workspace_root` with bounded count.
pub fn resolve_confined_upload_files(
    workspace_root: &Path,
    raw_paths: &[String],
) -> Result<Vec<PathBuf>, BrowserError> {
    if raw_paths.is_empty() {
        return Err(BrowserError::InvalidArgument(
            "`upload_file` requires at least one file path".to_owned(),
        ));
    }
    if raw_paths.len() > MAX_UPLOAD_FILES {
        return Err(BrowserError::InvalidArgument(format!(
            "`upload_file` accepts at most {MAX_UPLOAD_FILES} files per call (got {})",
            raw_paths.len()
        )));
    }
    raw_paths
        .iter()
        .map(|raw| resolve_confined_existing_file(workspace_root, raw))
        .collect()
}

/// Resolve a writable file destination strictly inside `root` without creating it yet.
///
/// Verifies every existing ancestor and target via [`ConfinedRoot::stat_entry`] so symlinks,
/// directories, FIFOs, ADS names, and reserved metadata paths fail closed (`CS-19`, `CS-34`).
pub fn resolve_confined_write_path(root: &Path, raw_path: &str) -> Result<PathBuf, BrowserError> {
    let (canonical_root, rel_str) = resolve_confined_relative(root, raw_path, false)?;
    reject_reserved_metadata_components(&rel_str, raw_path)?;
    let confined = ConfinedRoot::open(&canonical_root).map_err(|error| {
        BrowserError::InvalidArgument(format!(
            "confinement root `{}` is unavailable: {error}",
            root.display()
        ))
    })?;

    // Inspect each existing ancestor prefix without following symlinks.
    let segments: Vec<&str> = rel_str.split('/').collect();
    let mut prefix = String::new();
    for segment in segments.iter().take(segments.len().saturating_sub(1)) {
        if !prefix.is_empty() {
            prefix.push('/');
        }
        prefix.push_str(segment);
        match confined.stat_entry(&prefix) {
            Ok(info) if info.kind == EntryKind::Directory => {}
            Ok(info) if info.kind == EntryKind::Symlink => {
                return Err(BrowserError::InvalidArgument(format!(
                    "refusing to write through symlink ancestor `{prefix}` for `{raw_path}`"
                )));
            }
            Ok(_) => {
                return Err(BrowserError::InvalidArgument(format!(
                    "output parent `{prefix}` for `{raw_path}` is not a directory"
                )));
            }
            Err(FsSafeError::NotFound { .. }) => break,
            Err(error) => {
                return Err(BrowserError::InvalidArgument(format!(
                    "cannot inspect output parent `{prefix}` for `{raw_path}`: {error}"
                )));
            }
        }
    }

    match confined.stat_entry(&rel_str) {
        Ok(info) if info.kind == EntryKind::File => {}
        Ok(info) if info.kind == EntryKind::Symlink => {
            return Err(BrowserError::InvalidArgument(format!(
                "refusing to write through symlink `{raw_path}`"
            )));
        }
        Ok(info) if info.kind == EntryKind::Directory => {
            return Err(BrowserError::InvalidArgument(format!(
                "output path `{raw_path}` is an existing directory"
            )));
        }
        Ok(_) => {
            return Err(BrowserError::InvalidArgument(format!(
                "output path `{raw_path}` is not a regular file"
            )));
        }
        Err(FsSafeError::NotFound { .. }) => {}
        Err(error) => {
            return Err(BrowserError::InvalidArgument(format!(
                "cannot resolve output path `{raw_path}`: {error}"
            )));
        }
    }

    Ok(join_relative_segments(&canonical_root, &rel_str))
}

/// Validate a private raw-credential storage root (`storage_state_dir`), requiring it to be
/// an accessible non-symlink directory strictly outside `workspace_root` (no containment in
/// either direction) and outside any git repository (`CS-54`, `R19`).
pub fn validate_private_storage_root(
    storage_root: &Path,
    workspace_root: Option<&Path>,
) -> Result<PathBuf, BrowserError> {
    let canonical_storage = canonicalize_confinement_root(storage_root)?;
    if let Some(ws_root) = workspace_root {
        let canonical_ws =
            canonicalize_confinement_root(ws_root).or_else(|_| make_absolute_root(ws_root))?;
        if canonical_storage.starts_with(&canonical_ws)
            || canonical_ws.starts_with(&canonical_storage)
        {
            return Err(BrowserError::InvalidArgument(
                "private `storage_state_dir` must be strictly outside `workspace_root`".to_owned(),
            ));
        }
    }
    for ancestor in canonical_storage.ancestors() {
        if ancestor.join(".git").exists() {
            return Err(BrowserError::InvalidArgument(
                "private `storage_state_dir` must not reside inside a git repository".to_owned(),
            ));
        }
    }
    Ok(canonical_storage)
}

/// Atomically write raw credential `bytes` strictly beneath a private root directory (`0o700`
/// directories and `0o600` file permissions on Unix) without ever placing secret bytes on disk
/// with looser permissions (`CS-19`, `CS-34`, `CS-37`, `CS-54`, `R19`).
pub fn write_confined_private_bytes(
    root: &Path,
    raw_path: &str,
    bytes: &[u8],
) -> Result<PathBuf, BrowserError> {
    if bytes.len() > MAX_CONFINED_WRITE_BYTES {
        return Err(BrowserError::InvalidArgument(format!(
            "output payload ({} bytes) exceeds maximum confined write size ({MAX_CONFINED_WRITE_BYTES} bytes)",
            bytes.len()
        )));
    }
    let (canonical_root, rel_str) = resolve_confined_relative(root, raw_path, false)?;
    reject_reserved_metadata_components(&rel_str, raw_path)?;
    let confined = ConfinedRoot::open(&canonical_root).map_err(|error| {
        BrowserError::InvalidArgument(format!(
            "confinement root `{}` is unavailable: {error}",
            root.display()
        ))
    })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};

        // Lock down the private root directory itself to owner-only (`0o700`).
        fs::set_permissions(&canonical_root, fs::Permissions::from_mode(0o700)).map_err(
            |error| {
                BrowserError::InvalidArgument(format!(
                    "failed enforcing 0o700 permissions on private storage root: {error}"
                ))
            },
        )?;

        // Create missing intermediate directories one validated component at a time with `0o700`.
        let segments: Vec<&str> = rel_str.split('/').collect();
        let mut prefix = String::new();
        let mut current_dir = canonical_root.clone();
        for segment in segments.iter().take(segments.len().saturating_sub(1)) {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(segment);
            current_dir.push(segment);
            match confined.stat_entry(&prefix) {
                Ok(info) if info.kind == EntryKind::Directory => {
                    fs::set_permissions(&current_dir, fs::Permissions::from_mode(0o700)).map_err(
                        |error| {
                            BrowserError::InvalidArgument(format!(
                                "failed enforcing 0o700 permissions on `{prefix}`: {error}"
                            ))
                        },
                    )?;
                }
                Ok(_) => {
                    return Err(BrowserError::InvalidArgument(format!(
                        "private storage parent `{prefix}` is not a directory"
                    )));
                }
                Err(FsSafeError::NotFound { .. }) => {
                    let mut builder = fs::DirBuilder::new();
                    builder.mode(0o700);
                    match builder.create(&current_dir) {
                        Ok(()) => {}
                        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
                        Err(error) => {
                            return Err(BrowserError::InvalidArgument(format!(
                                "failed creating private directory `{prefix}`: {error}"
                            )));
                        }
                    }
                    let verified = confined.stat_entry(&prefix).map_err(|error| {
                        BrowserError::InvalidArgument(format!(
                            "failed verifying private directory `{prefix}`: {error}"
                        ))
                    })?;
                    if verified.kind != EntryKind::Directory {
                        return Err(BrowserError::InvalidArgument(format!(
                            "private directory `{prefix}` resolved to a non-directory"
                        )));
                    }
                    fs::set_permissions(&current_dir, fs::Permissions::from_mode(0o700)).map_err(
                        |error| {
                            BrowserError::InvalidArgument(format!(
                                "failed enforcing 0o700 permissions on `{prefix}`: {error}"
                            ))
                        },
                    )?;
                }
                Err(error) => {
                    return Err(BrowserError::InvalidArgument(format!(
                        "private storage parent `{prefix}` is invalid: {error}"
                    )));
                }
            }
        }

        // Ensure target exists as an empty `0o600` regular file (or tighten an existing regular
        // file via `fchmod` on a verified `O_NOFOLLOW` descriptor) BEFORE writing any secret byte,
        // so `ConfinedRoot::write_file_atomic` preserves `0o600` on its exclusive temp file too.
        match confined.stat_entry(&rel_str) {
            Ok(info) if info.kind == EntryKind::File => {}
            Ok(_) => {
                return Err(BrowserError::InvalidArgument(format!(
                    "private output path `{raw_path}` is not a regular file"
                )));
            }
            Err(FsSafeError::NotFound { .. }) => {
                confined
                    .write_file_atomic(&rel_str, &[], false, false)
                    .map_err(|error| {
                        BrowserError::InvalidArgument(format!(
                            "failed preparing private file `{raw_path}`: {error}"
                        ))
                    })?;
            }
            Err(error) => {
                return Err(BrowserError::InvalidArgument(format!(
                    "failed inspecting private file `{raw_path}`: {error}"
                )));
            }
        }

        let placeholder = confined.open_file_readonly(&rel_str).map_err(|error| {
            BrowserError::InvalidArgument(format!(
                "failed opening private file `{raw_path}` to enforce permissions: {error}"
            ))
        })?;
        placeholder
            .set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|error| {
                BrowserError::InvalidArgument(format!(
                    "failed enforcing 0o600 permissions on `{raw_path}`: {error}"
                ))
            })?;
        drop(placeholder);

        confined
            .write_file_atomic(&rel_str, bytes, false, true)
            .map_err(|error| {
                BrowserError::InvalidArgument(format!(
                    "failed writing private file `{raw_path}`: {error}"
                ))
            })?;

        let verified = confined.open_file_readonly(&rel_str).map_err(|error| {
            BrowserError::InvalidArgument(format!(
                "failed verifying written private file `{raw_path}`: {error}"
            ))
        })?;
        let mode = verified
            .metadata()
            .map_err(|error| {
                BrowserError::InvalidArgument(format!(
                    "failed reading metadata for private file `{raw_path}`: {error}"
                ))
            })?
            .permissions()
            .mode()
            & 0o777;
        drop(verified);
        if mode != 0o600 {
            return Err(BrowserError::InvalidArgument(format!(
                "private file `{raw_path}` has unexpected permissions {mode:#o}; expected 0o600"
            )));
        }
    }

    #[cfg(not(unix))]
    {
        confined
            .write_file_atomic(&rel_str, bytes, true, true)
            .map_err(|error| {
                BrowserError::InvalidArgument(format!(
                    "failed writing private file `{raw_path}`: {error}"
                ))
            })?;
    }

    Ok(join_relative_segments(&canonical_root, &rel_str))
}

fn output_exists_error(raw_path: &str) -> BrowserError {
    BrowserError::InvalidArgument(format!(
        "`{raw_path}` already exists; choose another path, or pass `overwrite: true` to replace it"
    ))
}

/// Fail if [`write_confined_bytes`] could not write to `raw_path`. For data that is lost if it
/// cannot be written once it was collected.
pub(crate) fn check_confined_write_target(
    root: &Path,
    raw_path: &str,
    overwrite: bool,
) -> Result<(), BrowserError> {
    let target = resolve_confined_write_path(root, raw_path)?;
    if !overwrite && fs::symlink_metadata(target).is_ok() {
        return Err(output_exists_error(raw_path));
    }
    Ok(())
}

/// Atomically write `bytes` to a workspace-confined file path via
/// [`ConfinedRoot::write_file_atomic`], creating intermediate subdirectories strictly inside
/// `root` and enforcing [`MAX_CONFINED_WRITE_BYTES`] (`CS-19`, `CS-34`, `CS-37`). An existing file
/// is replaced only with `overwrite`.
pub fn write_confined_bytes(
    root: &Path,
    raw_path: &str,
    bytes: &[u8],
    overwrite: bool,
) -> Result<PathBuf, BrowserError> {
    if bytes.len() > MAX_CONFINED_WRITE_BYTES {
        return Err(BrowserError::InvalidArgument(format!(
            "output payload ({} bytes) exceeds maximum confined write size ({MAX_CONFINED_WRITE_BYTES} bytes)",
            bytes.len()
        )));
    }
    let (canonical_root, rel_str) = resolve_confined_relative(root, raw_path, false)?;
    reject_reserved_metadata_components(&rel_str, raw_path)?;
    let confined = ConfinedRoot::open(&canonical_root).map_err(|error| {
        BrowserError::InvalidArgument(format!(
            "confinement root `{}` is unavailable: {error}",
            root.display()
        ))
    })?;
    confined
        .write_file_atomic(&rel_str, bytes, true, overwrite)
        .map_err(|error| match error {
            FsSafeError::AlreadyExists { .. } => output_exists_error(raw_path),
            other => BrowserError::InvalidArgument(format!("failed writing `{raw_path}`: {other}")),
        })?;
    Ok(join_relative_segments(&canonical_root, &rel_str))
}

/// Resolve (and create if needed) a confined directory strictly inside `root` (e.g. for browser
/// downloads via `Browser.setDownloadBehavior`).
pub fn resolve_confined_directory(
    root: &Path,
    raw_subdir: Option<&str>,
) -> Result<PathBuf, BrowserError> {
    let (canonical_root, rel_str) = match raw_subdir {
        Some(sub) => resolve_confined_relative(root, sub, true)?,
        None => (canonicalize_confinement_root(root)?, String::new()),
    };
    if rel_str.is_empty() {
        return Ok(canonical_root);
    }
    reject_reserved_metadata_components(&rel_str, raw_subdir.unwrap_or_default())?;

    let confined = ConfinedRoot::open(&canonical_root).map_err(|error| {
        BrowserError::InvalidArgument(format!(
            "confinement root `{}` is unavailable: {error}",
            root.display()
        ))
    })?;

    let mut prefix = String::new();
    let mut current_path = canonical_root.clone();
    for segment in rel_str.split('/') {
        if !prefix.is_empty() {
            prefix.push('/');
        }
        prefix.push_str(segment);
        current_path.push(segment);

        match confined.stat_entry(&prefix) {
            Ok(info) if info.kind == EntryKind::Directory => {}
            Ok(_) => {
                return Err(BrowserError::InvalidArgument(format!(
                    "confined directory component `{prefix}` is not a directory"
                )));
            }
            Err(FsSafeError::NotFound { .. }) => {
                // CS-19: `ConfinedRoot` does not currently expose a public `create_dir` helper,
                // and Chromium's `Browser.setDownloadBehavior` requires an existing OS directory
                // path. Every parent was verified via `ConfinedRoot::stat_entry` above, `segment`
                // passed `is_portable_name`, and the created entry is immediately re-verified via
                // `ConfinedRoot::stat_entry` below.
                match fs::create_dir(&current_path) {
                    Ok(()) => {}
                    Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
                    Err(error) => {
                        return Err(BrowserError::InvalidArgument(format!(
                            "failed creating confined directory `{prefix}`: {error}"
                        )));
                    }
                }
                let verified = confined.stat_entry(&prefix).map_err(|error| {
                    BrowserError::InvalidArgument(format!(
                        "failed verifying confined directory `{prefix}`: {error}"
                    ))
                })?;
                if verified.kind != EntryKind::Directory {
                    return Err(BrowserError::InvalidArgument(format!(
                        "confined directory `{prefix}` resolved to a non-directory"
                    )));
                }
            }
            Err(error) => {
                return Err(BrowserError::InvalidArgument(format!(
                    "confined directory `{prefix}` is invalid: {error}"
                )));
            }
        }
    }

    Ok(current_path)
}

/// Sanitize a browser-suggested download filename into a safe single path segment.
pub fn sanitize_download_filename(raw: &str) -> String {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or("").trim();
    let mut cleaned = String::with_capacity(base.len().min(MAX_DOWNLOAD_FILENAME_LEN));
    for ch in base.chars() {
        let forbidden =
            ch.is_control() || matches!(ch, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|');
        let mapped = if forbidden { '_' } else { ch };
        if cleaned.len().saturating_add(mapped.len_utf8()) > MAX_DOWNLOAD_FILENAME_LEN {
            break;
        }
        cleaned.push(mapped);
    }
    let trimmed = cleaned.trim_matches(['.', ' ']);
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." || !is_portable_name(trimmed) {
        "download.bin".to_owned()
    } else {
        trimmed.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_workspace(label: &str) -> PathBuf {
        let dir = env::temp_dir().join(format!(
            "oms-tool-browser-confinement-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |dur| dur.as_nanos())
        ));
        fs::create_dir_all(&dir).expect("create temp workspace");
        dir
    }

    #[test]
    fn confined_upload_allows_workspace_file_and_rejects_traversal_and_missing() {
        let root = temp_workspace("upload");
        let nested = root.join("assets");
        fs::create_dir_all(&nested).expect("create nested dir");
        let file = nested.join("report.pdf");
        fs::write(&file, b"%PDF-1.4").expect("write file");

        let canon_root = canonicalize_confinement_root(&root).expect("canon root");
        let resolved =
            resolve_confined_existing_file(&root, "assets/report.pdf").expect("valid relative");
        assert_eq!(resolved, canon_root.join("assets").join("report.pdf"));

        let resolved_abs =
            resolve_confined_existing_file(&root, &resolved.to_string_lossy()).expect("valid abs");
        assert_eq!(resolved_abs, resolved);

        for rejected in [
            "",
            "   ",
            "../outside.txt",
            "assets/../../etc/passwd",
            "/etc/passwd",
            "assets",
            "assets/missing.pdf",
            "assets/bad\0name.txt",
        ] {
            assert!(
                resolve_confined_existing_file(&root, rejected).is_err(),
                "expected rejection for `{rejected}`"
            );
        }

        drop(fs::remove_dir_all(&root));
    }

    #[test]
    fn confined_paths_reject_windows_ads_and_trailing_dots_or_spaces_for_relative_and_absolute() {
        let root = temp_workspace("ads-portable");
        let canon = canonicalize_confinement_root(&root).expect("canon");

        let rel_cases = [
            "report.txt:hidden",
            "report.txt::$DATA",
            "dir::$INDEX_ALLOCATION/file.txt",
            "report.txt.",
            "dir./report.txt",
            "report.txt ",
            "dir /report.txt",
            "NUL",
            "CON.txt",
            ".git/config",
            ".oms/state.json",
        ];
        for rel in rel_cases {
            assert!(
                resolve_confined_write_path(&root, rel).is_err(),
                "expected write-path rejection for relative `{rel}`"
            );
            assert!(
                resolve_confined_directory(&root, Some(rel)).is_err(),
                "expected directory rejection for relative `{rel}`"
            );
            let abs = format!("{}/{rel}", canon.display());
            assert!(
                resolve_confined_write_path(&root, &abs).is_err(),
                "expected write-path rejection for absolute `{abs}`"
            );
            assert!(
                resolve_confined_existing_file(&root, &abs).is_err(),
                "expected existing-file rejection for absolute `{abs}`"
            );
            assert!(
                resolve_confined_directory(&root, Some(&abs)).is_err(),
                "expected directory rejection for absolute `{abs}`"
            );
        }

        drop(fs::remove_dir_all(&root));
    }

    #[test]
    fn confined_bounded_read_enforces_size_limit_before_returning() {
        let root = temp_workspace("bounded-read");
        write_confined_bytes(&root, "state/small.json", b"{\"ok\":true}", false)
            .expect("write small");
        write_confined_bytes(&root, "state/big.json", &vec![b'x'; 256], false).expect("write big");

        let small =
            read_confined_bytes_bounded(&root, "state/small.json", 64).expect("within bound");
        assert_eq!(small, b"{\"ok\":true}");

        let err = read_confined_bytes_bounded(&root, "state/big.json", 64)
            .expect_err("oversized read must fail closed");
        assert!(matches!(err, BrowserError::InvalidArgument(_)));

        drop(fs::remove_dir_all(&root));
    }

    #[cfg(unix)]
    #[test]
    fn confined_upload_and_write_reject_symlink_escape() {
        use std::os::unix::fs::symlink;

        let root = temp_workspace("symlink-root");
        let outside = temp_workspace("symlink-outside");
        let secret = outside.join("secret.txt");
        fs::write(&secret, b"top-secret").expect("write outside file");

        let link = root.join("escape.txt");
        symlink(&secret, &link).expect("create symlink");
        assert!(resolve_confined_existing_file(&root, "escape.txt").is_err());
        assert!(read_confined_bytes_bounded(&root, "escape.txt", 1024).is_err());
        assert!(write_confined_bytes(&root, "escape.txt", b"overwrite", true).is_err());

        let dir_link = root.join("escape-dir");
        symlink(&outside, &dir_link).expect("create dir symlink");
        assert!(write_confined_bytes(&root, "escape-dir/out.png", b"data", true).is_err());
        assert!(resolve_confined_write_path(&root, "escape-dir/out.png").is_err());
        assert!(resolve_confined_directory(&root, Some("escape-dir")).is_err());

        drop(fs::remove_dir_all(&root));
        drop(fs::remove_dir_all(&outside));
    }

    #[test]
    fn confined_write_and_download_filename_sanitization_work() {
        let root = temp_workspace("write");
        let written = write_confined_bytes(&root, "shots/page.png", b"png-data", false)
            .expect("write confined");
        assert_eq!(
            read_confined_bytes_bounded(&root, "shots/page.png", 1024).expect("read back"),
            b"png-data"
        );
        assert!(written.starts_with(canonicalize_confinement_root(&root).expect("canon")));

        let dl_dir = resolve_confined_directory(&root, Some("downloads/tab1")).expect("dl dir");
        assert!(dl_dir.starts_with(canonicalize_confinement_root(&root).expect("canon")));

        assert_eq!(sanitize_download_filename("../../evil.exe"), "evil.exe");
        assert_eq!(sanitize_download_filename(".."), "download.bin");
        assert_eq!(sanitize_download_filename("my:file?.pdf"), "my_file_.pdf");
        assert_eq!(sanitize_download_filename("NUL"), "download.bin");

        drop(fs::remove_dir_all(&root));
    }

    #[test]
    fn private_storage_root_rejects_workspace_overlap_and_git_repo_ancestors() {
        let workspace = temp_workspace("priv-ws");
        let outside = temp_workspace("priv-outside");
        let nested_in_ws = workspace.join("nested-state");
        fs::create_dir_all(&nested_in_ws).expect("nested");

        assert!(validate_private_storage_root(&workspace, Some(&workspace)).is_err());
        assert!(validate_private_storage_root(&nested_in_ws, Some(&workspace)).is_err());
        let parent_of_ws = workspace.parent().expect("parent");
        assert!(validate_private_storage_root(parent_of_ws, Some(&workspace)).is_err());

        let git_repo = temp_workspace("priv-git");
        fs::create_dir_all(git_repo.join(".git")).expect("mkdir .git");
        let inside_git = git_repo.join("state");
        fs::create_dir_all(&inside_git).expect("mkdir state");
        assert!(validate_private_storage_root(&inside_git, Some(&workspace)).is_err());

        let valid = validate_private_storage_root(&outside, Some(&workspace))
            .expect("disjoint non-git private dir must succeed");
        let written = write_confined_private_bytes(&valid, "sessions/portal.json", b"{\"ok\":1}")
            .expect("write private bytes");
        assert!(written.starts_with(&valid));
        assert_eq!(
            read_confined_bytes_bounded(&valid, "sessions/portal.json", 1024).expect("read"),
            b"{\"ok\":1}"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let file_mode = fs::metadata(&written)
                .expect("file meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(file_mode, 0o600, "private file must have 0o600 permissions");
            let parent_mode = fs::metadata(written.parent().expect("parent"))
                .expect("dir meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(
                parent_mode, 0o700,
                "private parent directory must have 0o700 permissions"
            );
            let root_mode = fs::metadata(&valid)
                .expect("root meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(
                root_mode, 0o700,
                "private root directory must have 0o700 permissions"
            );
        }

        drop(fs::remove_dir_all(&workspace));
        drop(fs::remove_dir_all(&outside));
        drop(fs::remove_dir_all(&git_repo));
    }
}
