//! Extended CDP commands for cookies, telemetry domains, downloads, JS dialogs,
//! emulation overrides, and tracing.

use serde_json::{Value, json};

use crate::{
    cdp::client::CdpClient,
    emulation::GeolocationOverride,
    error::BrowserError,
    storage::{BrowserCookie, resolve_host_only_cookie_url},
};

impl CdpClient {
    /// `Runtime.enable` (best-effort against lightweight mock/relay servers that omit Runtime domain).
    pub async fn runtime_enable(&self, session_id: Option<&str>) -> Result<(), BrowserError> {
        match self
            .send_command("Runtime.enable", json!({}), session_id)
            .await
        {
            Ok(_) | Err(BrowserError::CdpProtocol { .. }) => Ok(()),
            Err(error) => Err(error),
        }
    }

    /// `Network.enable` (best-effort against lightweight mock/relay servers that omit Network domain).
    pub async fn network_enable(&self, session_id: Option<&str>) -> Result<(), BrowserError> {
        match self
            .send_command("Network.enable", json!({}), session_id)
            .await
        {
            Ok(_) | Err(BrowserError::CdpProtocol { .. }) => Ok(()),
            Err(error) => Err(error),
        }
    }

    /// `Network.getCookies` -> returns cookies matching `urls` (or the active page and all of its
    /// subframes when omitted).
    pub async fn network_get_cookies(
        &self,
        session_id: Option<&str>,
        urls: Option<&[String]>,
    ) -> Result<Vec<BrowserCookie>, BrowserError> {
        let params = match urls {
            Some(list) if !list.is_empty() => json!({ "urls": list }),
            _ => json!({}),
        };
        let res = self
            .send_command("Network.getCookies", params, session_id)
            .await?;
        let raw_list = res
            .get("cookies")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let mut cookies = Vec::with_capacity(raw_list.len());
        for entry in raw_list {
            let name = entry
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let value = entry
                .get("value")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            cookies.push(BrowserCookie {
                name,
                value,
                domain: entry
                    .get("domain")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                path: entry.get("path").and_then(Value::as_str).map(str::to_owned),
                url: None,
                expires: entry.get("expires").and_then(Value::as_f64),
                http_only: entry
                    .get("httpOnly")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                secure: entry
                    .get("secure")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                same_site: entry
                    .get("sameSite")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
            });
        }
        Ok(cookies)
    }

    /// `Network.setCookies` -> applies validated cookies to the browser session as host-only
    /// cookies (always passing `url` and omitting `domain` so Chromium never widens a bare domain
    /// into a `.domain` subdomain wildcard, and populating `fallback_url` when a cookie omits both
    /// `url` and `domain`).
    pub async fn network_set_cookies(
        &self,
        session_id: Option<&str>,
        cookies: &[BrowserCookie],
        fallback_url: Option<&str>,
    ) -> Result<(), BrowserError> {
        let mut wire = Vec::with_capacity(cookies.len());
        for cookie in cookies {
            let resolved_url = resolve_host_only_cookie_url(cookie, fallback_url)?;
            let mut obj = serde_json::Map::new();
            obj.insert("name".to_owned(), json!(cookie.name));
            obj.insert("value".to_owned(), json!(cookie.value));
            obj.insert("url".to_owned(), json!(resolved_url));
            if let Some(path) = &cookie.path {
                obj.insert("path".to_owned(), json!(path));
            }
            if let Some(expires) = cookie.expires {
                obj.insert("expires".to_owned(), json!(expires));
            }
            obj.insert("httpOnly".to_owned(), json!(cookie.http_only));
            obj.insert("secure".to_owned(), json!(cookie.secure));
            if let Some(same_site) = &cookie.same_site {
                obj.insert("sameSite".to_owned(), json!(same_site));
            }
            wire.push(Value::Object(obj));
        }
        let _ = self
            .send_command("Network.setCookies", json!({ "cookies": wire }), session_id)
            .await?;
        Ok(())
    }

    /// `Network.deleteCookies` -> deletes a single cookie by name and optional scope.
    pub async fn network_delete_cookies(
        &self,
        session_id: Option<&str>,
        name: &str,
        url: Option<&str>,
        domain: Option<&str>,
        path: Option<&str>,
    ) -> Result<(), BrowserError> {
        let mut obj = serde_json::Map::new();
        obj.insert("name".to_owned(), json!(name));
        if let Some(url) = url {
            obj.insert("url".to_owned(), json!(url));
        }
        if let Some(domain) = domain {
            obj.insert("domain".to_owned(), json!(domain));
        }
        if let Some(path) = path {
            obj.insert("path".to_owned(), json!(path));
        }
        let _ = self
            .send_command("Network.deleteCookies", Value::Object(obj), session_id)
            .await?;
        Ok(())
    }

    /// `Network.clearBrowserCookies` -> removes all cookies in the active browser context.
    pub async fn network_clear_browser_cookies(
        &self,
        session_id: Option<&str>,
    ) -> Result<(), BrowserError> {
        let _ = self
            .send_command("Network.clearBrowserCookies", json!({}), session_id)
            .await?;
        Ok(())
    }

    /// `Page.handleJavaScriptDialog` -> accepts or dismisses the open alert/confirm/prompt dialog.
    pub async fn page_handle_javascript_dialog(
        &self,
        session_id: Option<&str>,
        accept: bool,
        prompt_text: Option<&str>,
    ) -> Result<(), BrowserError> {
        let mut params = serde_json::Map::new();
        params.insert("accept".to_owned(), json!(accept));
        if let Some(text) = prompt_text {
            params.insert("promptText".to_owned(), json!(text));
        }
        let _ = self
            .send_command(
                "Page.handleJavaScriptDialog",
                Value::Object(params),
                session_id,
            )
            .await?;
        Ok(())
    }

    /// Post `Page.handleJavaScriptDialog` without waiting for a reply (used by async auto-policy).
    pub(crate) async fn post_handle_javascript_dialog(
        &self,
        session_id: Option<&str>,
        accept: bool,
    ) -> Result<(), BrowserError> {
        self.post_command(
            "Page.handleJavaScriptDialog",
            json!({ "accept": accept }),
            session_id,
        )
        .await
    }

    /// Configure browser downloads to save strictly inside `download_path` (`Browser.setDownloadBehavior`
    /// with fallback to `Page.setDownloadBehavior`).
    pub async fn set_download_behavior(
        &self,
        session_id: Option<&str>,
        behavior: &str,
        download_path: Option<&str>,
    ) -> Result<(), BrowserError> {
        let mut params = serde_json::Map::new();
        params.insert("behavior".to_owned(), json!(behavior));
        params.insert("eventsEnabled".to_owned(), json!(true));
        if let Some(path) = download_path {
            params.insert("downloadPath".to_owned(), json!(path));
        }
        let payload = Value::Object(params);
        match self
            .send_command("Browser.setDownloadBehavior", payload.clone(), None)
            .await
        {
            Ok(_) => Ok(()),
            Err(BrowserError::CdpProtocol { .. }) => {
                let _ = self
                    .send_command("Page.setDownloadBehavior", payload, session_id)
                    .await?;
                Ok(())
            }
            Err(error) => Err(error),
        }
    }

    /// `Emulation.setUserAgentOverride`.
    pub async fn emulation_set_user_agent_override(
        &self,
        session_id: Option<&str>,
        user_agent: &str,
    ) -> Result<(), BrowserError> {
        let _ = self
            .send_command(
                "Emulation.setUserAgentOverride",
                json!({ "userAgent": user_agent }),
                session_id,
            )
            .await?;
        Ok(())
    }

    /// `Emulation.setGeolocationOverride`.
    pub async fn emulation_set_geolocation_override(
        &self,
        session_id: Option<&str>,
        geo: GeolocationOverride,
    ) -> Result<(), BrowserError> {
        geo.validate()?;
        let _ = self
            .send_command(
                "Emulation.setGeolocationOverride",
                json!({
                    "latitude": geo.latitude,
                    "longitude": geo.longitude,
                    "accuracy": geo.accuracy.unwrap_or(1.0),
                }),
                session_id,
            )
            .await?;
        Ok(())
    }

    /// `Emulation.clearGeolocationOverride`.
    pub async fn emulation_clear_geolocation_override(
        &self,
        session_id: Option<&str>,
    ) -> Result<(), BrowserError> {
        let _ = self
            .send_command("Emulation.clearGeolocationOverride", json!({}), session_id)
            .await?;
        Ok(())
    }

    /// `Emulation.setTimezoneOverride`.
    pub async fn emulation_set_timezone_override(
        &self,
        session_id: Option<&str>,
        timezone_id: &str,
    ) -> Result<(), BrowserError> {
        let _ = self
            .send_command(
                "Emulation.setTimezoneOverride",
                json!({ "timezoneId": timezone_id }),
                session_id,
            )
            .await?;
        Ok(())
    }

    /// `Emulation.setLocaleOverride`.
    pub async fn emulation_set_locale_override(
        &self,
        session_id: Option<&str>,
        locale: &str,
    ) -> Result<(), BrowserError> {
        let _ = self
            .send_command(
                "Emulation.setLocaleOverride",
                json!({ "locale": locale }),
                session_id,
            )
            .await?;
        Ok(())
    }

    /// `Emulation.setEmulatedMedia` (color scheme, reduced motion, etc.).
    pub async fn emulation_set_emulated_media(
        &self,
        session_id: Option<&str>,
        features: &[(&str, &str)],
    ) -> Result<(), BrowserError> {
        let wire_features: Vec<Value> = features
            .iter()
            .map(|(name, value)| json!({ "name": name, "value": value }))
            .collect();
        let _ = self
            .send_command(
                "Emulation.setEmulatedMedia",
                json!({ "features": wire_features }),
                session_id,
            )
            .await?;
        Ok(())
    }

    /// `Network.emulateNetworkConditions` (toggle offline mode).
    pub async fn network_emulate_network_conditions(
        &self,
        session_id: Option<&str>,
        offline: bool,
    ) -> Result<(), BrowserError> {
        let _ = self
            .send_command(
                "Network.emulateNetworkConditions",
                json!({
                    "offline": offline,
                    "latency": 0,
                    "downloadThroughput": -1,
                    "uploadThroughput": -1,
                }),
                session_id,
            )
            .await?;
        Ok(())
    }

    /// `Tracing.start` -> starts CDP performance tracing.
    pub async fn tracing_start(
        &self,
        session_id: Option<&str>,
        categories: Option<&[String]>,
        screenshots: bool,
    ) -> Result<(), BrowserError> {
        let mut cats: Vec<String> = categories.filter(|list| !list.is_empty()).map_or_else(
            || {
                vec![
                    "devtools.timeline".to_owned(),
                    "blink.user_timing".to_owned(),
                    "loading".to_owned(),
                ]
            },
            ToOwned::to_owned,
        );
        if screenshots
            && !cats
                .iter()
                .any(|cat| cat == "disabled-by-default-devtools.screenshot")
        {
            cats.push("disabled-by-default-devtools.screenshot".to_owned());
        }
        let _ = self
            .send_command(
                "Tracing.start",
                json!({
                    "traceConfig": {
                        "includedCategories": cats,
                    },
                    "transferMode": "ReportEvents",
                }),
                session_id,
            )
            .await?;
        Ok(())
    }

    /// `Tracing.end` -> requests Chromium to flush `Tracing.dataCollected` and emit `Tracing.tracingComplete`.
    pub async fn tracing_end(&self, session_id: Option<&str>) -> Result<(), BrowserError> {
        let _ = self
            .send_command("Tracing.end", json!({}), session_id)
            .await?;
        Ok(())
    }
}
