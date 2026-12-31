use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OsType {
    Windows,
    Mac,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DeviceRole {
    Controller,
    Receiver,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EdgeSide {
    Right,
    Left,
    Top,
    Bottom,
}

impl EdgeSide {
    pub fn opposite(self) -> Self {
        match self {
            EdgeSide::Right => EdgeSide::Left,
            EdgeSide::Left => EdgeSide::Right,
            EdgeSide::Top => EdgeSide::Bottom,
            EdgeSide::Bottom => EdgeSide::Top,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KvmConfig {
    pub pin: String,
    #[serde(default)]
    pub passphrase: String,
    #[serde(default = "default_true")]
    pub strict_lan_only: bool,
    #[serde(default = "default_true")]
    pub lock_to_paired_device: bool,
    pub role: DeviceRole,
    pub local_os: OsType,
    pub remote_os: OsType,
    pub secondary_edge: EdgeSide,
    pub map_cmd_to_ctrl: bool,
    pub sync_clipboard: bool,
    pub sensitivity: f64,
    pub lan_port: u16,
    pub server_url: String,
    pub use_local_lan: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum WireMessage {
    #[serde(rename = "input:mouse_move")]
    MouseMove { x: f64, y: f64 },
    #[serde(rename = "input:mouse_click")]
    MouseClick {
        button: String,
        action: String,
        x: f64,
        y: f64,
    },
    #[serde(rename = "input:mouse_scroll")]
    MouseScroll { dx: i32, dy: i32 },
    #[serde(rename = "input:key")]
    KeyEvent {
        key: String,
        action: String,
        #[serde(rename = "sourceOs")]
        source_os: String,
    },
    #[serde(rename = "clipboard:push")]
    ClipboardPush { text: String },
    #[serde(rename = "clipboard:synced")]
    ClipboardSynced { text: String },
    #[serde(rename = "screen:switch")]
    ScreenSwitch { target: String },
    #[serde(rename = "ping:request")]
    PingRequest {
        #[serde(rename = "clientTime")]
        client_time: u64,
    },
    #[serde(rename = "ping:response")]
    PingResponse {
        #[serde(rename = "clientTime")]
        client_time: u64,
    },
}

// Compact binary frame tags for zero-JSON hot path over TCP_NODELAY
const TAG_MOUSE_MOVE: u8 = 0x01;
const TAG_MOUSE_CLICK: u8 = 0x02;
const TAG_MOUSE_SCROLL: u8 = 0x03;
const TAG_KEY_EVENT: u8 = 0x04;
const TAG_CLIPBOARD: u8 = 0x05;
const TAG_SCREEN_SWITCH: u8 = 0x06;
const TAG_PING_REQ: u8 = 0x07;
const TAG_PING_RES: u8 = 0x08;

impl WireMessage {
    /// Encodes mouse/keyboard events into tiny fixed binary payloads (9 bytes for MouseMove)
    /// to eliminate JSON overhead before ChaCha20-Poly1305 encryption.
    pub fn encode_binary(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(32);
        match self {
            WireMessage::MouseMove { x, y } => {
                buf.push(TAG_MOUSE_MOVE);
                buf.extend_from_slice(&(*x as f32).to_be_bytes());
                buf.extend_from_slice(&(*y as f32).to_be_bytes());
            }
            WireMessage::MouseClick { button, action, x, y } => {
                buf.push(TAG_MOUSE_CLICK);
                let b = match button.as_str() {
                    "right" => 1u8,
                    "middle" => 2u8,
                    _ => 0u8,
                };
                let a = if action == "up" { 1u8 } else { 0u8 };
                buf.push(b);
                buf.push(a);
                buf.extend_from_slice(&(*x as f32).to_be_bytes());
                buf.extend_from_slice(&(*y as f32).to_be_bytes());
            }
            WireMessage::MouseScroll { dx, dy } => {
                buf.push(TAG_MOUSE_SCROLL);
                buf.extend_from_slice(&(*dx as i16).to_be_bytes());
                buf.extend_from_slice(&(*dy as i16).to_be_bytes());
            }
            WireMessage::KeyEvent { key, action, source_os } => {
                let kb = key.as_bytes();
                let len = kb.len().min(64) as u8;
                buf.push(TAG_KEY_EVENT);
                buf.push(if action == "up" { 1u8 } else { 0u8 });
                buf.push(if source_os == "mac" { 1u8 } else { 0u8 });
                buf.push(len);
                buf.extend_from_slice(&kb[..len as usize]);
            }
            WireMessage::ClipboardPush { text } | WireMessage::ClipboardSynced { text } => {
                let tb = text.as_bytes();
                let len = tb.len().min(60_000) as u32;
                buf.push(TAG_CLIPBOARD);
                buf.extend_from_slice(&len.to_be_bytes());
                buf.extend_from_slice(&tb[..len as usize]);
            }
            WireMessage::ScreenSwitch { target } => {
                buf.push(TAG_SCREEN_SWITCH);
                buf.push(if target == "remote" || target == "receiver" { 1u8 } else { 0u8 });
            }
            WireMessage::PingRequest { client_time } => {
                buf.push(TAG_PING_REQ);
                buf.extend_from_slice(&client_time.to_be_bytes());
            }
            WireMessage::PingResponse { client_time } => {
                buf.push(TAG_PING_RES);
                buf.extend_from_slice(&client_time.to_be_bytes());
            }
        }
        buf
    }

    pub fn decode_binary(data: &[u8]) -> Option<Self> {
        let tag = *data.first()?;
        let body = &data[1..];
        match tag {
            TAG_MOUSE_MOVE if body.len() == 8 => {
                let x = f32::from_be_bytes(body[0..4].try_into().ok()?) as f64;
                let y = f32::from_be_bytes(body[4..8].try_into().ok()?) as f64;
                if !x.is_finite() || !y.is_finite() {
                    return None;
                }
                Some(WireMessage::MouseMove {
                    x: x.clamp(0.0, 1.0),
                    y: y.clamp(0.0, 1.0),
                })
            }
            TAG_MOUSE_CLICK if body.len() == 10 => {
                let button = match body[0] {
                    1 => "right",
                    2 => "middle",
                    _ => "left",
                };
                let action = if body[1] == 1 { "up" } else { "down" };
                let x = f32::from_be_bytes(body[2..6].try_into().ok()?) as f64;
                let y = f32::from_be_bytes(body[6..10].try_into().ok()?) as f64;
                Some(WireMessage::MouseClick {
                    button: button.to_string(),
                    action: action.to_string(),
                    x: x.clamp(0.0, 1.0),
                    y: y.clamp(0.0, 1.0),
                })
            }
            TAG_MOUSE_SCROLL if body.len() == 4 => {
                let dx = i16::from_be_bytes(body[0..2].try_into().ok()?) as i32;
                let dy = i16::from_be_bytes(body[2..4].try_into().ok()?) as i32;
                Some(WireMessage::MouseScroll { dx, dy })
            }
            TAG_KEY_EVENT if body.len() >= 3 => {
                let action = if body[0] == 1 { "up" } else { "down" };
                let source_os = if body[1] == 1 { "mac" } else { "windows" };
                let len = body[2] as usize;
                if body.len() != 3 + len {
                    return None;
                }
                let key = std::str::from_utf8(&body[3..3 + len]).ok()?.to_string();
                Some(WireMessage::KeyEvent {
                    key,
                    action: action.to_string(),
                    source_os: source_os.to_string(),
                })
            }
            TAG_CLIPBOARD if body.len() >= 4 => {
                let len = u32::from_be_bytes(body[0..4].try_into().ok()?) as usize;
                if body.len() != 4 + len || len > 60_000 {
                    return None;
                }
                let text = std::str::from_utf8(&body[4..4 + len]).ok()?.to_string();
                Some(WireMessage::ClipboardSynced { text })
            }
            TAG_SCREEN_SWITCH if body.len() == 1 => Some(WireMessage::ScreenSwitch {
                target: if body[0] == 1 { "remote" } else { "local" }.to_string(),
            }),
            TAG_PING_REQ if body.len() == 8 => Some(WireMessage::PingRequest {
                client_time: u64::from_be_bytes(body[0..8].try_into().ok()?),
            }),
            TAG_PING_RES if body.len() == 8 => Some(WireMessage::PingResponse {
                client_time: u64::from_be_bytes(body[0..8].try_into().ok()?),
            }),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemInfo {
    pub os: OsType,
    pub device_name: String,
    pub local_ip: String,
    pub screen_width: u32,
    pub screen_height: u32,
    pub accessibility_granted: bool,
    pub input_monitoring_granted: bool,
    pub local_fingerprint: String,
    pub trusted_peer_fingerprint: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KvmRuntimeStatus {
    pub running: bool,
    pub connected: bool,
    pub encrypted: bool,
    pub cipher_suite: String,
    pub active_target: String,
    pub peer_count: usize,
    pub latency_us: Option<u64>,
    pub latency_ms: Option<f64>,
    pub endpoint: String,
    pub peer_fingerprint: Option<String>,
    pub last_event: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mouse_move_roundtrip_is_9_bytes() {
        let msg = WireMessage::MouseMove { x: 0.25, y: 0.75 };
        let bin = msg.encode_binary();
        assert_eq!(bin.len(), 9);
        match WireMessage::decode_binary(&bin) {
            Some(WireMessage::MouseMove { x, y }) => {
                assert!((x - 0.25).abs() < 1e-6);
                assert!((y - 0.75).abs() < 1e-6);
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn click_scroll_key_roundtrip() {
        let click = WireMessage::MouseClick {
            button: "right".into(),
            action: "up".into(),
            x: 0.5,
            y: 0.5,
        };
        assert!(matches!(
            WireMessage::decode_binary(&click.encode_binary()),
            Some(WireMessage::MouseClick { .. })
        ));
        let scroll = WireMessage::MouseScroll { dx: 0, dy: -3 };
        match WireMessage::decode_binary(&scroll.encode_binary()) {
            Some(WireMessage::MouseScroll { dx, dy }) => assert_eq!((dx, dy), (0, -3)),
            other => panic!("unexpected: {other:?}"),
        }
        let key = WireMessage::KeyEvent {
            key: "Enter".into(),
            action: "down".into(),
            source_os: "mac".into(),
        };
        match WireMessage::decode_binary(&key.encode_binary()) {
            Some(WireMessage::KeyEvent { key, .. }) => assert_eq!(key, "Enter"),
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn screen_switch_roundtrip_both_directions() {
        for target in ["remote", "local"] {
            let msg = WireMessage::ScreenSwitch { target: target.into() };
            match WireMessage::decode_binary(&msg.encode_binary()) {
                Some(WireMessage::ScreenSwitch { target: t }) => assert_eq!(t, target),
                other => panic!("unexpected: {other:?}"),
            }
        }
        assert_eq!(EdgeSide::Right.opposite(), EdgeSide::Left);
        assert_eq!(EdgeSide::Top.opposite(), EdgeSide::Bottom);
    }

    #[test]
    fn garbage_is_rejected() {
        assert!(WireMessage::decode_binary(&[]).is_none());
        assert!(WireMessage::decode_binary(&[0xFF, 1, 2, 3]).is_none());
        assert!(WireMessage::decode_binary(&[0x01, 0, 0]).is_none());
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PermissionsStatus {
    pub os: OsType,
    pub accessibility_granted: bool,
    pub input_monitoring_granted: bool,
    pub capture_active: bool,
    pub capture_error: Option<String>,
}
