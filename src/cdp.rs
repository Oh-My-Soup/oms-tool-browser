//! Real async Chrome `DevTools` Protocol (CDP) WebSocket client over `tokio-tungstenite`.
//!
//! Multiplexes typed CDP JSON-RPC commands (`Target.createTarget`, `Target.getTargets`,
//! `Target.closeTarget`, `Page.enable`, `Page.navigate`, `Page.getFrameTree`,
//! `Emulation.setDeviceMetricsOverride`,
//! `Accessibility.getFullAXTree`, `DOM.resolveNode`, `DOM.getContentQuads`,
//! `Input.dispatchMouseEvent`, `Input.dispatchKeyEvent`, `Runtime.evaluate`,
//! `Page.captureScreenshot`) and streams async CDP events (`Page.frameNavigated`,
//! `Page.loadEventFired`) with real-time `B5` redirect origin re-verification. The `Fetch` domain
//! holds back every request until it is checked.

mod client;
mod document;
mod extensions;
mod input;
mod interception;
mod page;
mod payload;
mod target;

pub use client::CdpClient;
pub(crate) use page::main_frame_navigation_url;
pub use payload::{
    CdpEvalResult, CdpEvent, CdpRemoteObject, CdpTargetInfo, DispatchKeyEventParams,
    DispatchMouseEventParams, VerifiedNavigation, ViewportClip,
};
