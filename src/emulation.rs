//! Viewport, device preset, geolocation, timezone, locale, and media emulation models.

use serde::{Deserialize, Serialize};

use crate::{browser::BrowserViewport, error::BrowserError};

/// Built-in device emulation descriptor.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DevicePreset {
    pub name: &'static str,
    pub viewport: BrowserViewport,
    pub user_agent: &'static str,
    pub has_touch: bool,
}

/// Built-in desktop and mobile emulation device presets.
pub const BUILTIN_DEVICE_PRESETS: &[DevicePreset] = &[
    DevicePreset {
        name: "Desktop Chrome",
        viewport: BrowserViewport {
            width: 1280,
            height: 896,
            scale: 1.0,
            is_mobile: false,
        },
        user_agent: "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        has_touch: false,
    },
    DevicePreset {
        name: "iPhone 14",
        viewport: BrowserViewport {
            width: 390,
            height: 844,
            scale: 3.0,
            is_mobile: true,
        },
        user_agent: "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1",
        has_touch: true,
    },
    DevicePreset {
        name: "iPhone 15 Pro",
        viewport: BrowserViewport {
            width: 393,
            height: 852,
            scale: 3.0,
            is_mobile: true,
        },
        user_agent: "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1",
        has_touch: true,
    },
    DevicePreset {
        name: "Pixel 7",
        viewport: BrowserViewport {
            width: 412,
            height: 896,
            scale: 2.625,
            is_mobile: true,
        },
        user_agent: "Mozilla/5.0 (Linux; Android 14; Pixel 7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36",
        has_touch: true,
    },
    DevicePreset {
        name: "iPad Air",
        viewport: BrowserViewport {
            width: 820,
            height: 896,
            scale: 2.0,
            is_mobile: true,
        },
        user_agent: "Mozilla/5.0 (iPad; CPU OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1",
        has_touch: true,
    },
];

/// Look up a built-in [`DevicePreset`] case-insensitively.
pub fn lookup_device_preset(name: &str) -> Option<&'static DevicePreset> {
    let trimmed = name.trim();
    BUILTIN_DEVICE_PRESETS
        .iter()
        .find(|preset| preset.name.eq_ignore_ascii_case(trimmed))
}

/// Return all built-in device preset names.
pub fn known_device_preset_names() -> Vec<&'static str> {
    BUILTIN_DEVICE_PRESETS
        .iter()
        .map(|preset| preset.name)
        .collect()
}

/// Validated GPS geolocation override for `Emulation.setGeolocationOverride`.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct GeolocationOverride {
    pub latitude: f64,
    pub longitude: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accuracy: Option<f64>,
}

impl GeolocationOverride {
    /// Validate coordinate bounds (`latitude` in `[-90, 90]`, `longitude` in `[-180, 180]`).
    pub fn validate(&self) -> Result<(), BrowserError> {
        if !self.latitude.is_finite() || !(-90.0..=90.0).contains(&self.latitude) {
            return Err(BrowserError::InvalidArgument(format!(
                "geolocation latitude `{}` must be finite and within -90..=90",
                self.latitude
            )));
        }
        if !self.longitude.is_finite() || !(-180.0..=180.0).contains(&self.longitude) {
            return Err(BrowserError::InvalidArgument(format!(
                "geolocation longitude `{}` must be finite and within -180..=180",
                self.longitude
            )));
        }
        if let Some(acc) = self.accuracy {
            if !acc.is_finite() || acc < 0.0 {
                return Err(BrowserError::InvalidArgument(format!(
                    "geolocation accuracy `{acc}` must be finite and non-negative"
                )));
            }
        }
        Ok(())
    }
}

/// Combined viewport, device, geolocation, timezone, locale, and media emulation parameters.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct EmulationOptions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub viewport: Option<BrowserViewport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub geolocation: Option<GeolocationOverride>,
    #[serde(default)]
    pub clear_geolocation: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timezone_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locale: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color_scheme: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reduced_motion: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offline: Option<bool>,
}

impl EmulationOptions {
    /// Validate all configured emulation fields fail-closed (`CS-34`).
    pub fn validate(&self) -> Result<(), BrowserError> {
        if let Some(device) = self.device.as_deref() {
            if lookup_device_preset(device).is_none() {
                return Err(BrowserError::InvalidArgument(format!(
                    "unknown device preset `{device}`; available: {}",
                    known_device_preset_names().join(", ")
                )));
            }
        }
        if let Some(geo) = &self.geolocation {
            geo.validate()?;
        }
        if let Some(tz) = self.timezone_id.as_deref() {
            let trimmed = tz.trim();
            if trimmed.is_empty()
                || trimmed.len() > 128
                || !trimmed
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '/' | '_' | '-' | '+'))
            {
                return Err(BrowserError::InvalidArgument(format!(
                    "invalid IANA timezone_id `{tz}`"
                )));
            }
        }
        if let Some(locale) = self.locale.as_deref() {
            let trimmed = locale.trim();
            if trimmed.is_empty()
                || trimmed.len() > 64
                || !trimmed
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_'))
            {
                return Err(BrowserError::InvalidArgument(format!(
                    "invalid locale `{locale}`"
                )));
            }
        }
        if let Some(scheme) = self.color_scheme.as_deref() {
            if !matches!(scheme, "dark" | "light" | "no-preference") {
                return Err(BrowserError::InvalidArgument(format!(
                    "unsupported color_scheme `{scheme}`; expected `dark`, `light`, or `no-preference`"
                )));
            }
        }
        if let Some(ua) = self.user_agent.as_deref() {
            if ua.len() > 1024 || ua.bytes().any(|byte| byte < 0x20 || byte == 0x7F) {
                return Err(BrowserError::InvalidArgument(
                    "invalid user_agent string".to_owned(),
                ));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn emulation_options_validate_devices_geolocation_timezone_and_color_scheme() {
        let valid = EmulationOptions {
            device: Some("iphone 14".to_owned()),
            geolocation: Some(GeolocationOverride {
                latitude: 37.7749,
                longitude: -122.4194,
                accuracy: Some(15.0),
            }),
            timezone_id: Some("America/Los_Angeles".to_owned()),
            locale: Some("en-US".to_owned()),
            color_scheme: Some("dark".to_owned()),
            reduced_motion: Some(true),
            offline: Some(false),
            ..EmulationOptions::default()
        };
        valid.validate().expect("valid emulation options");

        assert!(
            EmulationOptions {
                device: Some("UnknownPhone 99".to_owned()),
                ..EmulationOptions::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            EmulationOptions {
                geolocation: Some(GeolocationOverride {
                    latitude: 95.0,
                    longitude: 0.0,
                    accuracy: None,
                }),
                ..EmulationOptions::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            EmulationOptions {
                timezone_id: Some("Bad Timezone;drop".to_owned()),
                ..EmulationOptions::default()
            }
            .validate()
            .is_err()
        );
    }
}
