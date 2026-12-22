//! Key events for text and named keys.

use crate::{
    cdp::{CdpClient, DispatchKeyEventParams},
    error::BrowserError,
};

pub(super) async fn dispatch_text_keys(
    client: &CdpClient,
    session_id: Option<&str>,
    text: &str,
) -> Result<(), BrowserError> {
    for ch in text.chars() {
        let key_text = ch.to_string();
        client
            .input_dispatch_key_event(
                session_id,
                &DispatchKeyEventParams {
                    event_type: "keyDown".to_owned(),
                    key: Some(key_text.clone()),
                    code: None,
                    text: Some(key_text.clone()),
                    windows_virtual_key_code: Some(ch as u32),
                },
            )
            .await?;
        client
            .input_dispatch_key_event(
                session_id,
                &DispatchKeyEventParams {
                    event_type: "keyUp".to_owned(),
                    key: Some(key_text),
                    code: None,
                    text: None,
                    windows_virtual_key_code: Some(ch as u32),
                },
            )
            .await?;
    }
    Ok(())
}

pub(super) async fn dispatch_named_key(
    client: &CdpClient,
    session_id: Option<&str>,
    raw_key: &str,
) -> Result<String, BrowserError> {
    let (key, code, vk, text) = match raw_key.to_ascii_lowercase().as_str() {
        "enter" | "return" => ("Enter", "Enter", 13u32, Some("\r")),
        "tab" => ("Tab", "Tab", 9u32, None),
        "escape" | "esc" => ("Escape", "Escape", 27u32, None),
        "backspace" => ("Backspace", "Backspace", 8u32, None),
        "delete" | "del" => ("Delete", "Delete", 46u32, None),
        "space" | " " => (" ", "Space", 32u32, Some(" ")),
        "arrowup" | "up" => ("ArrowUp", "ArrowUp", 38u32, None),
        "arrowdown" | "down" => ("ArrowDown", "ArrowDown", 40u32, None),
        "arrowleft" | "left" => ("ArrowLeft", "ArrowLeft", 37u32, None),
        "arrowright" | "right" => ("ArrowRight", "ArrowRight", 39u32, None),
        "home" => ("Home", "Home", 36u32, None),
        "end" => ("End", "End", 35u32, None),
        "pageup" => ("PageUp", "PageUp", 33u32, None),
        "pagedown" => ("PageDown", "PageDown", 34u32, None),
        _ => {
            let mut chars = raw_key.chars();
            if let (Some(ch), None) = (chars.next(), chars.next()) {
                let key_text = ch.to_string();
                client
                    .input_dispatch_key_event(
                        session_id,
                        &DispatchKeyEventParams {
                            event_type: "keyDown".to_owned(),
                            key: Some(key_text.clone()),
                            code: None,
                            text: Some(key_text.clone()),
                            windows_virtual_key_code: Some(ch as u32),
                        },
                    )
                    .await?;
                client
                    .input_dispatch_key_event(
                        session_id,
                        &DispatchKeyEventParams {
                            event_type: "keyUp".to_owned(),
                            key: Some(key_text.clone()),
                            code: None,
                            text: None,
                            windows_virtual_key_code: Some(ch as u32),
                        },
                    )
                    .await?;
                return Ok(key_text);
            }
            return Err(BrowserError::InvalidArgument(format!(
                "unsupported browser key `{raw_key}`"
            )));
        }
    };

    client
        .input_dispatch_key_event(
            session_id,
            &DispatchKeyEventParams {
                event_type: "keyDown".to_owned(),
                key: Some(key.to_owned()),
                code: Some(code.to_owned()),
                text: text.map(str::to_owned),
                windows_virtual_key_code: Some(vk),
            },
        )
        .await?;
    client
        .input_dispatch_key_event(
            session_id,
            &DispatchKeyEventParams {
                event_type: "keyUp".to_owned(),
                key: Some(key.to_owned()),
                code: Some(code.to_owned()),
                text: None,
                windows_virtual_key_code: Some(vk),
            },
        )
        .await?;
    Ok(key.to_owned())
}
