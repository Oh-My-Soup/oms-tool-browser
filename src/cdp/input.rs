//! Mouse and key events.

use serde_json::json;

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

    /// Dispatch a pointer hover (`mouseMoved`) to `(x, y)`.
    pub async fn dispatch_hover(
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
        .await
    }

    /// Dispatch a left-button mouse drag from `(from_x, from_y)` to `(to_x, to_y)` in `steps` increments.
    pub async fn dispatch_drag(
        &self,
        session_id: Option<&str>,
        from_x: f64,
        from_y: f64,
        to_x: f64,
        to_y: f64,
        steps: u8,
    ) -> Result<(), BrowserError> {
        let clamped_steps = steps.clamp(1, 50);
        self.dispatch_hover(session_id, from_x, from_y).await?;
        self.input_dispatch_mouse_event(
            session_id,
            &DispatchMouseEventParams {
                event_type: "mousePressed".to_owned(),
                x: from_x,
                y: from_y,
                button: Some("left".to_owned()),
                buttons: Some(1),
                click_count: Some(1),
            },
        )
        .await?;
        for step in 1..=clamped_steps {
            let ratio = f64::from(step) / f64::from(clamped_steps);
            let cur_x = from_x + (to_x - from_x) * ratio;
            let cur_y = from_y + (to_y - from_y) * ratio;
            self.input_dispatch_mouse_event(
                session_id,
                &DispatchMouseEventParams {
                    event_type: "mouseMoved".to_owned(),
                    x: cur_x,
                    y: cur_y,
                    button: Some("left".to_owned()),
                    buttons: Some(1),
                    click_count: Some(0),
                },
            )
            .await?;
        }
        self.input_dispatch_mouse_event(
            session_id,
            &DispatchMouseEventParams {
                event_type: "mouseReleased".to_owned(),
                x: to_x,
                y: to_y,
                button: Some("left".to_owned()),
                buttons: Some(0),
                click_count: Some(1),
            },
        )
        .await
    }

    /// Dispatch a mouse wheel scroll (`mouseWheel`) at `(x, y)` with `(delta_x, delta_y)`.
    pub async fn dispatch_scroll(
        &self,
        session_id: Option<&str>,
        x: f64,
        y: f64,
        delta_x: f64,
        delta_y: f64,
    ) -> Result<(), BrowserError> {
        let _ = self
            .send_command(
                "Input.dispatchMouseEvent",
                json!({
                    "type": "mouseWheel",
                    "x": x,
                    "y": y,
                    "deltaX": delta_x,
                    "deltaY": delta_y,
                }),
                session_id,
            )
            .await?;
        Ok(())
    }

    /// Select the whole content of the focused field, on every system.
    pub(crate) async fn select_all(&self, session_id: Option<&str>) -> Result<(), BrowserError> {
        for (event_type, commands) in [("rawKeyDown", json!(["selectAll"])), ("keyUp", json!([]))] {
            self.send_command(
                "Input.dispatchKeyEvent",
                json!({
                    "type": event_type,
                    "key": "a",
                    "code": "KeyA",
                    "windowsVirtualKeyCode": 65,
                    "commands": commands,
                }),
                session_id,
            )
            .await?;
        }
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
