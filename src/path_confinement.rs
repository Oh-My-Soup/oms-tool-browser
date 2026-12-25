//! Workspace and download path confinement (RFC-0002 `CS-34`, `CS-37`).
//!
//! Ensures file uploads, screenshot saves, HAR/trace exports, and download directories stay
//! strictly inside an explicitly configured root directory and cannot escape via `..`,
//! absolute paths outside the root, Windows alternate data streams, or symlinks.

use std::{
    fs,
    path::{Component, Path, PathBuf},
};

use oms_contracts::RelativeResourcePath;

use crate::error::BrowserError;

/// Maximum number of local files accepted by a single `upload_file` call (`CS-37`).
pub const MAX_UPLOAD_FILES: usize = 32;

/// Hard upper bound on bytes written by browser artifact/export saves (`CS-37`).
pub const MAX_CONFINED_WRITE_BYTES: usize = 64 * 1024 * 1024;

/// Maximum sanitized download filename byte length.
pub const MAX_DOWNLOAD_FILENAME_LEN: usize = 200;

/// Canonicalize a configured confinement root directory, failing closed if missing or not a directory.
pub fn canonicalize_confinement_root(root: &Path) -> Result<PathBuf, BrowserError> {
    let canonical = fs::canonicalize(root).map_err(|error| {
        BrowserError::InvalidArgument(format!(
            "confinement root `{}` is unavailable: {error}",
            root.display()
        ))
    })?;
    if !canonical.is_dir() {
        return Err(BrowserError::InvalidArgument(format!(
            "confinement root `{}` is not a directory",
            root.display()
        )));
    }
    Ok(canonical)
}

/// Convert a caller-supplied path into a candidate path anchored under `canonical_root`,
/// rejecting control characters, traversal (`..`), and escapes outside `canonical_root`.
fn resolve_lexical_candidate(
    canonical_root: &Path,
    raw_path: &str,
    allow_root: bool,
) -> Result<PathBuf, BrowserError> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return if allow_root {
            Ok(canonical_root.to_path_buf())
        } else {
            Err(BrowserError::InvalidArgument(
                "file path must not be empty".to_owned(),
            ))
        };
    }
    if trimmed.bytes().any(|byte| byte < 0x20 || byte == 0x7F) {
        return Err(BrowserError::InvalidArgument(
            "file path must not contain NUL or control characters".to_owned(),
        ));
    }

    let as_path = Path::new(trimmed);
    if as_path.is_absolute() {
        // Reject any `..` segments lexically before touching the filesystem.
        for component in as_path.components() {
            if matches!(component, Component::ParentDir) {
                return Err(BrowserError::InvalidArgument(
                    "path traversal (`..`) is forbidden".to_owned(),
                ));
            }
        }
        if let Ok(rel) = as_path.strip_prefix(canonical_root) {
            return Ok(canonical_root.join(rel));
        }
        // Check if an existing ancestor resolves under `canonical_root` (handles symlinks in temp roots
        // such as `/var` -> `/private/var` on macOS).
        if let Ok(canon_existing) = canonicalize_longest_existing_prefix(as_path) {
            if canon_existing.starts_with(canonical_root) {
                return Ok(canon_existing);
            }
        }
        return Err(BrowserError::InvalidArgument(format!(
            "path `{trimmed}` escapes confined workspace root"
        )));
    }

    let normalized = trimmed.replace('\\', "/");
    let relative = RelativeResourcePath::parse(&normalized).map_err(|error| {
        BrowserError::InvalidArgument(format!(
            "invalid confined relative path `{trimmed}`: {error}"
        ))
    })?;
    if relative.is_root() && !allow_root {
        return Err(BrowserError::InvalidArgument(
            "file path must name a file inside the workspace root".to_owned(),
        ));
    }
    let mut joined = canonical_root.to_path_buf();
    for segment in relative.segments() {
        joined.push(segment);
    }
    Ok(joined)
}

/// Canonicalize the longest existing prefix of `path` and re-append any non-existing tail segments.
fn canonicalize_longest_existing_prefix(path: &Path) -> Result<PathBuf, std::io::Error> {
    let mut current = path.to_path_buf();
    let mut tail = Vec::new();
    loop {
        if current.exists() {
            let mut canonical = fs::canonicalize(&current)?;
            for segment in tail.into_iter().rev() {
                canonical.push(segment);
            }
            return Ok(canonical);
        }
        let Some(name) = current.file_name() else {
            return fs::canonicalize(path);
        };
        tail.push(name.to_os_string());
        if !current.pop() {
            return fs::canonicalize(path);
        }
    }
}

/// Resolve an existing regular file strictly inside `workspace_root` (for `upload_file`).
///
/// Fails closed on traversal, missing files, directories, and symlinks pointing outside the root.
pub fn resolve_confined_existing_file(
    workspace_root: &Path,
    raw_path: &str,
) -> Result<PathBuf, BrowserError> {
    let canonical_root = canonicalize_confinement_root(workspace_root)?;
    let candidate = resolve_lexical_candidate(&canonical_root, raw_path, false)?;
    let canonical_file = fs::canonicalize(&candidate).map_err(|error| {
        BrowserError::InvalidArgument(format!(
            "upload file `{raw_path}` cannot be accessed: {error}"
        ))
    })?;
    if !canonical_file.starts_with(&canonical_root) {
        return Err(BrowserError::InvalidArgument(format!(
            "upload file `{raw_path}` resolves outside confined workspace root"
        )));
    }
    let meta = fs::metadata(&canonical_file).map_err(|error| {
        BrowserError::InvalidArgument(format!("upload file `{raw_path}` stat failed: {error}"))
    })?;
    if !meta.is_file() {
        return Err(BrowserError::InvalidArgument(format!(
            "upload path `{raw_path}` must be a regular file"
        )));
    }
    Ok(canonical_file)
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
/// Verifies that the longest existing ancestor and any existing target symlink stay inside `root`.
pub fn resolve_confined_write_path(root: &Path, raw_path: &str) -> Result<PathBuf, BrowserError> {
    let canonical_root = canonicalize_confinement_root(root)?;
    let candidate = resolve_lexical_candidate(&canonical_root, raw_path, false)?;
    if candidate == canonical_root {
        return Err(BrowserError::InvalidArgument(
            "output file path must not point to the confinement root directory itself".to_owned(),
        ));
    }

    // Reject symlinks at the target location itself.
    if let Ok(meta) = fs::symlink_metadata(&candidate) {
        if meta.file_type().is_symlink() {
            return Err(BrowserError::InvalidArgument(format!(
                "refusing to write through symlink `{raw_path}`"
            )));
        }
        if meta.is_dir() {
            return Err(BrowserError::InvalidArgument(format!(
                "output path `{raw_path}` is an existing directory"
            )));
        }
    }

    let resolved = canonicalize_longest_existing_prefix(&candidate).map_err(|error| {
        BrowserError::InvalidArgument(format!("cannot resolve output path `{raw_path}`: {error}"))
    })?;
    if !resolved.starts_with(&canonical_root) {
        return Err(BrowserError::InvalidArgument(format!(
            "output path `{raw_path}` escapes confined root"
        )));
    }
    Ok(resolved)
}

/// Write `bytes` to a workspace-confined file path, creating intermediate subdirectories strictly
/// inside `root` and enforcing [`MAX_CONFINED_WRITE_BYTES`].
pub fn write_confined_bytes(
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
    let canonical_root = canonicalize_confinement_root(root)?;
    let dest = resolve_confined_write_path(&canonical_root, raw_path)?;
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).map_err(|error| {
            BrowserError::InvalidArgument(format!(
                "failed creating output parent directory for `{raw_path}`: {error}"
            ))
        })?;
        let canonical_parent = fs::canonicalize(parent).map_err(|error| {
            BrowserError::InvalidArgument(format!(
                "failed canonicalizing output parent directory for `{raw_path}`: {error}"
            ))
        })?;
        if !canonical_parent.starts_with(&canonical_root) {
            return Err(BrowserError::InvalidArgument(format!(
                "output parent directory for `{raw_path}` escapes confined root"
            )));
        }
    }
    fs::write(&dest, bytes).map_err(|error| {
        BrowserError::InvalidArgument(format!("failed writing `{raw_path}`: {error}"))
    })?;
    Ok(dest)
}

/// Resolve (and create if needed) a confined directory strictly inside `root` (e.g. for downloads).
pub fn resolve_confined_directory(
    root: &Path,
    raw_subdir: Option<&str>,
) -> Result<PathBuf, BrowserError> {
    let canonical_root = canonicalize_confinement_root(root)?;
    let candidate = match raw_subdir {
        Some(sub) => resolve_lexical_candidate(&canonical_root, sub, true)?,
        None => canonical_root.clone(),
    };
    let resolved_before = canonicalize_longest_existing_prefix(&candidate).map_err(|error| {
        BrowserError::InvalidArgument(format!("invalid confined directory: {error}"))
    })?;
    if !resolved_before.starts_with(&canonical_root) {
        return Err(BrowserError::InvalidArgument(
            "directory escapes confined root".to_owned(),
        ));
    }
    fs::create_dir_all(&resolved_before).map_err(|error| {
        BrowserError::InvalidArgument(format!("failed creating confined directory: {error}"))
    })?;
    let canonical_dir = fs::canonicalize(&resolved_before).map_err(|error| {
        BrowserError::InvalidArgument(format!("failed canonicalizing confined directory: {error}"))
    })?;
    if !canonical_dir.starts_with(&canonical_root) || !canonical_dir.is_dir() {
        return Err(BrowserError::InvalidArgument(
            "resolved path escapes confined root or is not a directory".to_owned(),
        ));
    }
    Ok(canonical_dir)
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
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        "download.bin".to_owned()
    } else {
        trimmed.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_workspace(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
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

        let resolved =
            resolve_confined_existing_file(&root, "assets/report.pdf").expect("valid relative");
        assert_eq!(resolved, fs::canonicalize(&file).expect("canonical"));

        for rejected in [
            "",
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
        assert!(write_confined_bytes(&root, "escape.txt", b"overwrite").is_err());

        let dir_link = root.join("escape-dir");
        symlink(&outside, &dir_link).expect("create dir symlink");
        assert!(write_confined_bytes(&root, "escape-dir/out.png", b"data").is_err());
        assert!(resolve_confined_directory(&root, Some("escape-dir")).is_err());

        drop(fs::remove_dir_all(&root));
        drop(fs::remove_dir_all(&outside));
    }

    #[test]
    fn confined_write_and_download_filename_sanitization_work() {
        let root = temp_workspace("write");
        let written =
            write_confined_bytes(&root, "shots/page.png", b"png-data").expect("write confined");
        assert_eq!(fs::read(&written).expect("read back"), b"png-data");

        let dl_dir = resolve_confined_directory(&root, Some("downloads/tab1")).expect("dl dir");
        assert!(dl_dir.starts_with(fs::canonicalize(&root).expect("canon")));

        assert_eq!(sanitize_download_filename("../../evil.exe"), "evil.exe");
        assert_eq!(sanitize_download_filename(".."), "download.bin");
        assert_eq!(sanitize_download_filename("my:file?.pdf"), "my_file_.pdf");

        drop(fs::remove_dir_all(&root));
    }
}
