//! Multimodal `ImageRef` screenshot artifacts, raster dimension parsing, and screenshot diffing
//! (`[P1-15]`, RFC-0002 `CS-37`).

use std::{collections::BTreeMap, fmt};

use base64::Engine as _;
use oms_contracts::{BlobRef, ContentBlock, ContentDigest, ToolArtifact};
use serde::{Deserialize, Serialize};

use crate::error::BrowserError;

/// Maximum decoded raster image payload bytes accepted from CDP (`CS-37`).
pub const MAX_SCREENSHOT_BYTES: usize = 32 * 1024 * 1024;

/// Maximum retained per-tab diff baseline scopes (`CS-37`).
pub const MAX_DIFF_SCOPES_PER_TAB: usize = 8;

/// Decoded image pixel dimensions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageDimensions {
    pub width: u32,
    pub height: u32,
}

/// Real multimodal `ImageRef` payload constructed from a browser screenshot capture.
///
/// Carries raw PNG/JPEG/WebP bytes alongside canonical SHA-256 [`ContentDigest`],
/// content-addressed [`BlobRef`] (`blob:sha256:<hex>`), dimensions, and media type.
#[derive(Clone, PartialEq, Eq)]
pub struct ScreenshotImageRef {
    pub blob_ref: BlobRef,
    pub digest: ContentDigest,
    pub media_type: String,
    pub width: u32,
    pub height: u32,
    pub byte_size: usize,
    pub bytes: Vec<u8>,
}

impl fmt::Debug for ScreenshotImageRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScreenshotImageRef")
            .field("blob_ref", &self.blob_ref)
            .field("digest", &self.digest)
            .field("media_type", &self.media_type)
            .field("width", &self.width)
            .field("height", &self.height)
            .field("byte_size", &self.byte_size)
            .finish_non_exhaustive()
    }
}

impl ScreenshotImageRef {
    /// Construct a validated [`ScreenshotImageRef`] from decoded screenshot bytes.
    ///
    /// Parses actual PNG/JPEG/WebP header dimensions when available, falling back to
    /// `(fallback_width, fallback_height)` for synthetic test payloads.
    pub fn from_bytes(
        bytes: Vec<u8>,
        media_type: impl Into<String>,
        fallback_width: u32,
        fallback_height: u32,
    ) -> Result<Self, BrowserError> {
        if bytes.is_empty() {
            return Err(BrowserError::CdpProtocol {
                code: None,
                message: "Page.captureScreenshot returned empty image payload".to_owned(),
            });
        }
        if bytes.len() > MAX_SCREENSHOT_BYTES {
            return Err(BrowserError::CdpProtocol {
                code: None,
                message: format!(
                    "screenshot payload ({} bytes) exceeds maximum of {MAX_SCREENSHOT_BYTES} bytes",
                    bytes.len()
                ),
            });
        }
        let media_type = media_type.into();
        let digest = ContentDigest::sha256_of(&bytes);
        let blob_ref = BlobRef::from_sha256_digest(&digest);
        let dims = parse_image_dimensions(&bytes, &media_type).unwrap_or(ImageDimensions {
            width: fallback_width.max(1),
            height: fallback_height.max(1),
        });
        let byte_size = bytes.len();
        Ok(Self {
            blob_ref,
            digest,
            media_type,
            width: dims.width,
            height: dims.height,
            byte_size,
            bytes,
        })
    }

    /// Convert to canonical [`ContentBlock::ImageRef`] for multimodal tool outputs.
    pub fn to_content_block(&self) -> ContentBlock {
        ContentBlock::ImageRef {
            blob_ref: self.blob_ref.clone(),
            media_type: self.media_type.clone(),
        }
    }

    /// Convert to canonical [`ToolArtifact`] for durable artifact tracking.
    pub fn to_tool_artifact(&self, name: impl Into<String>) -> ToolArtifact {
        ToolArtifact {
            name: name.into(),
            media_type: self.media_type.clone(),
            blob_ref: self.blob_ref.clone(),
            digest: self.digest.clone(),
            byte_size: u64::try_from(self.byte_size).unwrap_or(u64::MAX),
        }
    }

    /// Standard base64 encoding of the raw image bytes.
    pub fn data_base64(&self) -> String {
        base64::engine::general_purpose::STANDARD.encode(&self.bytes)
    }
}

/// Parse pixel dimensions from PNG, JPEG, or WebP headers without external crates or `unsafe`.
pub fn parse_image_dimensions(bytes: &[u8], media_type: &str) -> Option<ImageDimensions> {
    match media_type {
        "image/png" => parse_png_dimensions(bytes),
        "image/jpeg" => parse_jpeg_dimensions(bytes),
        "image/webp" => parse_webp_dimensions(bytes),
        _ => parse_png_dimensions(bytes)
            .or_else(|| parse_jpeg_dimensions(bytes))
            .or_else(|| parse_webp_dimensions(bytes)),
    }
}

fn parse_png_dimensions(bytes: &[u8]) -> Option<ImageDimensions> {
    const PNG_SIG: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
    if bytes.get(..8)? != PNG_SIG || bytes.get(12..16)? != b"IHDR" {
        return None;
    }
    let width = u32::from_be_bytes(bytes.get(16..20)?.try_into().ok()?);
    let height = u32::from_be_bytes(bytes.get(20..24)?.try_into().ok()?);
    (width > 0 && height > 0).then_some(ImageDimensions { width, height })
}

fn parse_jpeg_dimensions(bytes: &[u8]) -> Option<ImageDimensions> {
    if bytes.get(..2)? != [0xFF, 0xD8] {
        return None;
    }
    let mut offset = 2usize;
    while offset.saturating_add(4) <= bytes.len() {
        if *bytes.get(offset)? != 0xFF {
            return None;
        }
        while bytes.get(offset) == Some(&0xFF) {
            offset = offset.saturating_add(1);
        }
        let marker = *bytes.get(offset)?;
        offset = offset.saturating_add(1);
        if marker == 0xD9 || marker == 0xDA {
            break;
        }
        let seg_len = usize::from(u16::from_be_bytes(
            bytes
                .get(offset..offset.saturating_add(2))?
                .try_into()
                .ok()?,
        ));
        if seg_len < 2 {
            return None;
        }
        // Baseline/extended/progressive SOF markers carry 16-bit height and width.
        let is_sof = matches!(
            marker,
            0xC0 | 0xC1
                | 0xC2
                | 0xC3
                | 0xC5
                | 0xC6
                | 0xC7
                | 0xC9
                | 0xCA
                | 0xCB
                | 0xCD
                | 0xCE
                | 0xCF
        );
        if is_sof {
            let height = u32::from(u16::from_be_bytes(
                bytes
                    .get(offset.saturating_add(3)..offset.saturating_add(5))?
                    .try_into()
                    .ok()?,
            ));
            let width = u32::from(u16::from_be_bytes(
                bytes
                    .get(offset.saturating_add(5)..offset.saturating_add(7))?
                    .try_into()
                    .ok()?,
            ));
            return (width > 0 && height > 0).then_some(ImageDimensions { width, height });
        }
        offset = offset.saturating_add(seg_len);
    }
    None
}

fn parse_webp_dimensions(bytes: &[u8]) -> Option<ImageDimensions> {
    if bytes.get(..4)? != b"RIFF" || bytes.get(8..12)? != b"WEBP" {
        return None;
    }
    let chunk = bytes.get(12..16)?;
    if chunk == b"VP8X" {
        let w_bytes = bytes.get(24..27)?;
        let h_bytes = bytes.get(27..30)?;
        let width = (u32::from(*w_bytes.first()?)
            | (u32::from(*w_bytes.get(1)?) << 8)
            | (u32::from(*w_bytes.get(2)?) << 16))
            .saturating_add(1);
        let height = (u32::from(*h_bytes.first()?)
            | (u32::from(*h_bytes.get(1)?) << 8)
            | (u32::from(*h_bytes.get(2)?) << 16))
            .saturating_add(1);
        return (width > 0 && height > 0).then_some(ImageDimensions { width, height });
    }
    if chunk == b"VP8 " && bytes.get(23..26)? == [0x9D, 0x01, 0x2A] {
        let raw_w = u16::from_le_bytes(bytes.get(26..28)?.try_into().ok()?);
        let raw_h = u16::from_le_bytes(bytes.get(28..30)?.try_into().ok()?);
        let width = u32::from(raw_w & 0x3FFF);
        let height = u32::from(raw_h & 0x3FFF);
        return (width > 0 && height > 0).then_some(ImageDimensions { width, height });
    }
    if chunk == b"VP8L" && *bytes.get(20)? == 0x2F {
        let bits = u32::from_le_bytes(bytes.get(21..25)?.try_into().ok()?);
        let width = (bits & 0x3FFF).saturating_add(1);
        let height = ((bits >> 14) & 0x3FFF).saturating_add(1);
        return (width > 0 && height > 0).then_some(ImageDimensions { width, height });
    }
    None
}

/// Comparison summary produced when diffing a screenshot against a prior capture.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScreenshotDiffResult {
    pub changed: bool,
    pub revision: u64,
    pub diff_ratio: f64,
    pub threshold: f64,
    pub previous_sha256: Option<String>,
    pub current_sha256: String,
    pub dimensions_changed: bool,
    pub previous_dimensions: Option<ImageDimensions>,
    pub current_dimensions: ImageDimensions,
    pub differing_bytes: usize,
    pub compared_bytes: usize,
}

#[derive(Clone)]
struct ScreenshotBaseline {
    sha256_hex: String,
    dimensions: ImageDimensions,
    bytes: Vec<u8>,
    revision: u64,
}

/// Prior screenshot baseline supplied to [`diff_screenshot_bytes`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScreenshotDiffBaseline<'a> {
    pub bytes: &'a [u8],
    pub sha256_hex: &'a str,
    pub dimensions: ImageDimensions,
    pub revision: u64,
}

/// Compute normalized diff ratio between an optional previous capture and `current_bytes`.
pub fn diff_screenshot_bytes(
    previous: Option<ScreenshotDiffBaseline<'_>>,
    current_bytes: &[u8],
    current_sha256: &str,
    current_dimensions: ImageDimensions,
    threshold: f64,
) -> ScreenshotDiffResult {
    let clamped_threshold = if threshold.is_finite() {
        threshold.clamp(0.0, 1.0)
    } else {
        0.0
    };

    let Some(prev) = previous else {
        return ScreenshotDiffResult {
            changed: true,
            revision: 1,
            diff_ratio: 1.0,
            threshold: clamped_threshold,
            previous_sha256: None,
            current_sha256: current_sha256.to_owned(),
            dimensions_changed: false,
            previous_dimensions: None,
            current_dimensions,
            differing_bytes: current_bytes.len(),
            compared_bytes: current_bytes.len(),
        };
    };

    let dimensions_changed = prev.dimensions != current_dimensions;
    if prev.sha256_hex == current_sha256 && !dimensions_changed {
        return ScreenshotDiffResult {
            changed: false,
            revision: prev.revision,
            diff_ratio: 0.0,
            threshold: clamped_threshold,
            previous_sha256: Some(prev.sha256_hex.to_owned()),
            current_sha256: current_sha256.to_owned(),
            dimensions_changed: false,
            previous_dimensions: Some(prev.dimensions),
            current_dimensions,
            differing_bytes: 0,
            compared_bytes: current_bytes.len(),
        };
    }

    let common = prev.bytes.len().min(current_bytes.len());
    let mut differing = prev.bytes.len().abs_diff(current_bytes.len());
    for idx in 0..common {
        if prev.bytes.get(idx) != current_bytes.get(idx) {
            differing = differing.saturating_add(1);
        }
    }
    let compared = prev.bytes.len().max(current_bytes.len());
    #[expect(
        clippy::cast_precision_loss,
        reason = "normalized screenshot diff ratio only needs f64 approximation"
    )]
    let diff_ratio = if compared == 0 {
        0.0
    } else {
        (differing as f64) / (compared as f64)
    };
    let changed = dimensions_changed || diff_ratio > clamped_threshold;
    let revision = if changed {
        prev.revision.saturating_add(1)
    } else {
        prev.revision
    };

    ScreenshotDiffResult {
        changed,
        revision,
        diff_ratio,
        threshold: clamped_threshold,
        previous_sha256: Some(prev.sha256_hex.to_owned()),
        current_sha256: current_sha256.to_owned(),
        dimensions_changed,
        previous_dimensions: Some(prev.dimensions),
        current_dimensions,
        differing_bytes: differing,
        compared_bytes: compared,
    }
}

/// Bounded per-tab screenshot diff history.
#[derive(Default)]
pub(crate) struct ScreenshotDiffTracker {
    baselines: BTreeMap<String, ScreenshotBaseline>,
}

impl ScreenshotDiffTracker {
    pub(crate) fn record(
        &mut self,
        scope: &str,
        image: &ScreenshotImageRef,
        threshold: f64,
    ) -> ScreenshotDiffResult {
        let current_dims = ImageDimensions {
            width: image.width,
            height: image.height,
        };
        let baseline = self
            .baselines
            .get(scope)
            .map(|prev| ScreenshotDiffBaseline {
                bytes: &prev.bytes,
                sha256_hex: &prev.sha256_hex,
                dimensions: prev.dimensions,
                revision: prev.revision,
            });
        let result = diff_screenshot_bytes(
            baseline,
            &image.bytes,
            image.digest.as_hex(),
            current_dims,
            threshold,
        );

        if !self.baselines.contains_key(scope) && self.baselines.len() >= MAX_DIFF_SCOPES_PER_TAB {
            if let Some(oldest_key) = self.baselines.keys().next().cloned() {
                self.baselines.remove(&oldest_key);
            }
        }
        if result.changed || !self.baselines.contains_key(scope) {
            self.baselines.insert(
                scope.to_owned(),
                ScreenshotBaseline {
                    sha256_hex: image.digest.as_hex().to_owned(),
                    dimensions: current_dims,
                    bytes: image.bytes.clone(),
                    revision: result.revision,
                },
            );
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_png_header(width: u32, height: u32, tail: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"\x89PNG\r\n\x1a\n");
        out.extend_from_slice(&13u32.to_be_bytes());
        out.extend_from_slice(b"IHDR");
        out.extend_from_slice(&width.to_be_bytes());
        out.extend_from_slice(&height.to_be_bytes());
        out.extend_from_slice(tail);
        out
    }

    #[test]
    fn image_ref_parses_png_dimensions_and_emits_sha256_blob_ref() {
        let png = synthetic_png_header(640, 480, b"payload-bytes");
        let img = ScreenshotImageRef::from_bytes(png.clone(), "image/png", 1280, 896)
            .expect("valid png image ref");
        assert_eq!(img.width, 640);
        assert_eq!(img.height, 480);
        assert_eq!(img.byte_size, png.len());
        assert_eq!(img.digest, ContentDigest::sha256_of(&png));
        assert_eq!(img.blob_ref, BlobRef::from_sha256_digest(&img.digest));
        assert_eq!(
            img.to_content_block(),
            ContentBlock::ImageRef {
                blob_ref: img.blob_ref.clone(),
                media_type: "image/png".to_owned(),
            }
        );
        let debug_text = format!("{img:?}");
        assert!(!debug_text.contains("payload-bytes"));
    }

    #[test]
    fn screenshot_diff_tracker_detects_unchanged_and_changed_frames() {
        let mut tracker = ScreenshotDiffTracker::default();
        let frame_one = ScreenshotImageRef::from_bytes(
            synthetic_png_header(320, 200, b"frame-aaaa"),
            "image/png",
            320,
            200,
        )
        .expect("frame one");
        let frame_two = ScreenshotImageRef::from_bytes(
            synthetic_png_header(320, 200, b"frame-bbbb"),
            "image/png",
            320,
            200,
        )
        .expect("frame two");

        let first = tracker.record("viewport", &frame_one, 0.01);
        assert!(first.changed);
        assert_eq!(first.revision, 1);

        let identical = tracker.record("viewport", &frame_one, 0.01);
        assert!(!identical.changed);
        assert_eq!(identical.revision, 1);
        assert!((identical.diff_ratio - 0.0).abs() < f64::EPSILON);

        let mutated = tracker.record("viewport", &frame_two, 0.01);
        assert!(mutated.changed);
        assert_eq!(mutated.revision, 2);
        assert!(mutated.diff_ratio > 0.01);
        assert_eq!(
            mutated.previous_sha256.as_deref(),
            Some(frame_one.digest.as_hex())
        );
    }
}
