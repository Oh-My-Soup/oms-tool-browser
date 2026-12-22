//! Mouse and key events.

use crate::{
    cdp::{
        client::CdpClient,
        payload::{DispatchKeyEventParams, DispatchMouseEventParams},
    },
    error::BrowserError,
};

impl CdpClient {
    /// `Input.dispatchMouseEvent` (`mouseMoved`, `mousePressed`, `mouseReleased`).
    pub async fn input_dispatch_mouse_event(
        &self,
        session_id: Option<&str>,
        params: &DispatchMouseEventParams,
    ) -> Result<(), BrowserError> {
        let val = serde_json::to_value(params).map_err(|error| {
            BrowserError::InvalidArgument(format!("invalid mouse event params: {error}"))
        })?;
        let _ = self
            .send_command("Input.dispatchMouseEvent", val, session_id)
            .await?;
        Ok(())
    }

    /// Perform a full left-button mouse click (`mouseMoved` -> `mousePressed` -> `mouseReleased`) at `(x, y)`.
    pub async fn dispatch_left_click(
        &self,
        session_id: Option<&str>,
        x: f64,
        y: f64,
    ) -> Result<(), BrowserError> {
        self.input_dispatch_mouse_event(
            session_id,
            &DispatchMouseEventParams {
                event_type: "mouseMoved".to_owned(),
                x,
                y,
                button: Some("none".to_owned()),
                buttons: Some(0),
                click_count: Some(0),
            },
        )
        .await?;
        self.input_dispatch_mouse_event(
            session_id,
            &DispatchMouseEventParams {
                event_type: "mousePressed".to_owned(),
                x,
                y,
                button: Some("left".to_owned()),
                buttons: Some(1),
                click_count: Some(1),
            },
        )
        .await?;
        self.input_dispatch_mouse_event(
            session_id,
            &DispatchMouseEventParams {
                event_type: "mouseReleased".to_owned(),
                x,
                y,
                button: Some("left".to_owned()),
                buttons: Some(0),
                click_count: Some(1),
            },
        )
        .await?;
        Ok(())
    }

    /// `Input.dispatchKeyEvent` (`keyDown`, `char`, `keyUp`).
    pub async fn input_dispatch_key_event(
        &self,
        session_id: Option<&str>,
        params: &DispatchKeyEventParams,
    ) -> Result<(), BrowserError> {
        let val = serde_json::to_value(params).map_err(|error| {
            BrowserError::InvalidArgument(format!("invalid key event params: {error}"))
        })?;
        let _ = self
            .send_command("Input.dispatchKeyEvent", val, session_id)
            .await?;
        Ok(())
    }
}
