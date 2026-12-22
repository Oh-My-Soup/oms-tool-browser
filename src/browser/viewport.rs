//! The viewport and its coordinate limits.

use serde::{Deserialize, Serialize};

use crate::error::BrowserError;

/// Coordinate-safe viewport width matching upstream `COORDINATE_SAFE_MAX_CAPTURE_WIDTH = 1280`.
pub const COORDINATE_SAFE_VIEWPORT_WIDTH: u32 = 1280;

/// Coordinate-safe viewport height matching upstream `COORDINATE_SAFE_MAX_CAPTURE_HEIGHT = 896`.
pub const COORDINATE_SAFE_VIEWPORT_HEIGHT: u32 = 896;

/// Largest device scale factor. The size of a screenshot grows with its square.
pub(super) const MAX_VIEWPORT_SCALE: f64 = 4.0;

/// Viewport geometry configured on a managed browser tab.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct BrowserViewport {
    pub width: u32,
    pub height: u32,
    #[serde(default = "default_scale")]
    pub scale: f64,
    #[serde(default)]
    pub is_mobile: bool,
}

const fn default_scale() -> f64 {
    1.0
}

impl Default for BrowserViewport {
    fn default() -> Self {
        Self::coordinate_safe()
    }
}

impl BrowserViewport {
    /// Coordinate-safe `1280x896` viewport at `scale = 1.0`.
    pub const fn coordinate_safe() -> Self {
        Self {
            width: COORDINATE_SAFE_VIEWPORT_WIDTH,
            height: COORDINATE_SAFE_VIEWPORT_HEIGHT,
            scale: 1.0,
            is_mobile: false,
        }
    }

    /// Clamp an arbitrary viewport into the coordinate-safe `<= 1280x896` bounding box
    /// while preserving aspect ratio (matching upstream coordinate-safe sizing).
    pub fn clamp_coordinate_safe(self) -> Self {
        let width = self.width.max(1);
        let height = self.height.max(1);
        let ratio_w = f64::from(COORDINATE_SAFE_VIEWPORT_WIDTH) / f64::from(width);
        let ratio_h = f64::from(COORDINATE_SAFE_VIEWPORT_HEIGHT) / f64::from(height);
        let ratio = 1.0_f64.min(ratio_w).min(ratio_h);
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "rounded and clamped to 1..=COORDINATE_SAFE_VIEWPORT_WIDTH"
        )]
        let safe_w = (f64::from(width) * ratio)
            .round()
            .clamp(1.0, f64::from(COORDINATE_SAFE_VIEWPORT_WIDTH)) as u32;
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "rounded and clamped to 1..=COORDINATE_SAFE_VIEWPORT_HEIGHT"
        )]
        let safe_h = (f64::from(height) * ratio)
            .round()
            .clamp(1.0, f64::from(COORDINATE_SAFE_VIEWPORT_HEIGHT)) as u32;
        Self {
            width: safe_w,
            height: safe_h,
            scale: if self.scale.is_finite() && self.scale > 0.0 {
                self.scale.min(MAX_VIEWPORT_SCALE)
            } else {
                1.0
            },
            is_mobile: self.is_mobile,
        }
    }
}

pub(super) fn validate_viewport_point(
    x: f64,
    y: f64,
    viewport: BrowserViewport,
) -> Result<(), BrowserError> {
    if !x.is_finite()
        || !y.is_finite()
        || x < 0.0
        || y < 0.0
        || x >= f64::from(viewport.width)
        || y >= f64::from(viewport.height)
    {
        return Err(BrowserError::InvalidArgument(format!(
            "click coordinates ({x}, {y}) are outside active coordinate-safe viewport ({}x{} px)",
            viewport.width, viewport.height
        )));
    }
    Ok(())
}
