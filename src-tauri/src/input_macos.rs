#[cfg(target_os = "macos")]
use core_foundation::runloop::{kCFRunLoopCommonModes, CFRunLoop};
#[cfg(target_os = "macos")]
use core_graphics::display::CGDisplay;
#[cfg(target_os = "macos")]
use core_graphics::event::{
    CGEvent, CGEventFlags, CGEventTap, CGEventTapLocation, CGEventTapOptions, CGEventTapPlacement,
    CGEventType, CGMouseButton, EventField, ScrollEventUnit,
};
#[cfg(target_os = "macos")]
use core_graphics::event_source::{CGEventSource, CGEventSourceStateID};
#[cfg(target_os = "macos")]
use core_graphics::geometry::CGPoint;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex, OnceLock,
};
use tokio::sync::mpsc;

use crate::protocol::{EdgeSide, KvmConfig, WireMessage};

const INJECT_TAG: i64 = 0x5359_4E43;

// Live capture state, surfaced in the permissions panel. A failed
// CGEventTap must never be silent (that was the v1.3 bug).
static CAPTURE_ACTIVE: AtomicBool = AtomicBool::new(false);
static CAPTURE_ERROR: OnceLock<Mutex<Option<String>>> = OnceLock::new();

fn capture_error_slot() -> &'static Mutex<Option<String>> {
    CAPTURE_ERROR.get_or_init(|| Mutex::new(None))
}
pub fn capture_active() -> bool {
    CAPTURE_ACTIVE.load(Ordering::Relaxed)
}
pub fn capture_error() -> Option<String> {
    capture_error_slot().lock().unwrap().clone()
}
pub(crate) fn set_capture_state(active: bool, error: Option<String>) {
    CAPTURE_ACTIVE.store(active, Ordering::Relaxed);
    *capture_error_slot().lock().unwrap() = error;
}

#[cfg(target_os = "macos")]
#[link(name = "ApplicationServices", kind = "framework")]
extern "C" {
    fn AXIsProcessTrusted() -> bool;
    fn AXIsProcessTrustedWithOptions(options: *const std::ffi::c_void) -> bool;
}

#[cfg(target_os = "macos")]
#[link(name = "IOKit", kind = "framework")]
extern "C" {
    // IOHIDRequestType: 0 = post event, 1 = listen event (Input Monitoring)
    fn IOHIDCheckAccess(request: u32) -> u32; // 0 granted, 1 denied, 2 unknown
    fn IOHIDRequestAccess(request: u32) -> bool;
}

pub fn is_accessibility_granted() -> bool {
    #[cfg(target_os = "macos")]
    unsafe {
        return AXIsProcessTrusted();
    }
    #[cfg(not(target_os = "macos"))]
    true
}

pub fn is_input_monitoring_granted() -> bool {
    #[cfg(target_os = "macos")]
    unsafe {
        return IOHIDCheckAccess(1) == 0;
    }
    #[cfg(not(target_os = "macos"))]
    true
}

/// Ask macOS for both permissions (system prompts). Safe to call repeatedly;
/// already-granted permissions do not prompt again.
pub fn request_permissions() {
    #[cfg(target_os = "macos")]
    unsafe {
        // Accessibility prompt via kAXTrustedCheckOptionPrompt = true
        use core_foundation::base::TCFType;
        use core_foundation::boolean::CFBoolean;
        use core_foundation::dictionary::CFDictionary;
        use core_foundation::string::CFString;
        let key = CFString::new("AXTrustedCheckOptionPrompt");
        let dict = CFDictionary::from_CFType_pairs(&[(key, CFBoolean::true_value())]);
        let _ = AXIsProcessTrustedWithOptions(dict.as_concrete_TypeRef() as *const _);
        // Input Monitoring prompt
        let _ = IOHIDRequestAccess(1);
    }
}

pub fn open_accessibility_settings() {
    open_privacy_settings("Privacy_Accessibility");
}

pub fn open_input_monitoring_settings() {
    open_privacy_settings("Privacy_ListenEvent");
}

fn open_privacy_settings(anchor: &str) {
    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("open")
            .arg(format!(
                "x-apple.systempreferences:com.apple.preference.security?{anchor}"
            ))
            .spawn();
    }
    #[cfg(not(target_os = "macos"))]
    let _ = anchor;
}

#[cfg(target_os = "macos")]
fn mac_keycode_to_wire(code: i64) -> Option<String> {
    let s = match code {
        36 => "Enter",
        48 => "Tab",
        49 => " ",
        51 => "Backspace",
        53 => "Escape",
        117 => "Delete",
        126 => "ArrowUp",
        125 => "ArrowDown",
        123 => "ArrowLeft",
        124 => "ArrowRight",
        115 => "Home",
        119 => "End",
        116 => "PageUp",
        121 => "PageDown",
        56 | 60 => "Shift",
        59 | 62 => "Control",
        58 | 61 => "Alt",
        55 | 54 => "Meta",
        100 => "F8",
        0 => "a", 11 => "b", 8 => "c", 2 => "d", 14 => "e", 3 => "f", 5 => "g", 4 => "h",
        34 => "i", 38 => "j", 40 => "k", 37 => "l", 46 => "m", 45 => "n", 31 => "o", 35 => "p",
        12 => "q", 15 => "r", 1 => "s", 17 => "t", 32 => "u", 9 => "v", 13 => "w", 7 => "x",
        16 => "y", 6 => "z",
        29 => "0", 18 => "1", 19 => "2", 20 => "3", 21 => "4", 23 => "5", 22 => "6", 26 => "7",
        28 => "8", 25 => "9",
        _ => return None,
    };
    Some(s.to_string())
}

#[cfg(target_os = "macos")]
fn wire_to_mac_keycode(key: &str, source_os: &str, map_cmd_to_ctrl: bool) -> Option<u16> {
    if map_cmd_to_ctrl && source_os == "windows" && key == "Control" {
        return Some(55); // Command
    }
    let code = match key {
        "Enter" => 36,
        "Tab" => 48,
        " " | "Space" => 49,
        "Backspace" => 51,
        "Escape" => 53,
        "Delete" => 117,
        "ArrowUp" => 126,
        "ArrowDown" => 125,
        "ArrowLeft" => 123,
        "ArrowRight" => 124,
        "Home" => 115,
        "End" => 119,
        "PageUp" => 116,
        "PageDown" => 121,
        "Shift" => 56,
        "Control" => 59,
        "Alt" => 58,
        "Meta" => 55,
        "F8" => 100,
        "a" | "A" => 0, "b" | "B" => 11, "c" | "C" => 8, "d" | "D" => 2, "e" | "E" => 14,
        "f" | "F" => 3, "g" | "G" => 5, "h" | "H" => 4, "i" | "I" => 34, "j" | "J" => 38,
        "k" | "K" => 40, "l" | "L" => 37, "m" | "M" => 46, "n" | "N" => 45, "o" | "O" => 31,
        "p" | "P" => 35, "q" | "Q" => 12, "r" | "R" => 15, "s" | "S" => 1, "t" | "T" => 17,
        "u" | "U" => 32, "v" | "V" => 9, "w" | "W" => 13, "x" | "X" => 7, "y" | "Y" => 16,
        "z" | "Z" => 6,
        "0" => 29, "1" => 18, "2" => 19, "3" => 20, "4" => 21, "5" => 23, "6" => 22, "7" => 26,
        "8" => 28, "9" => 25,
        _ => return None,
    };
    Some(code)
}

#[cfg(target_os = "macos")]
pub fn start_controller_hooks(
    config: KvmConfig,
    screen_w: u32,
    screen_h: u32,
    running: Arc<AtomicBool>,
    active_remote: Arc<AtomicBool>,
    connected: Arc<AtomicBool>,
    tx: mpsc::UnboundedSender<WireMessage>,
    on_switch: Arc<dyn Fn(bool) + Send + Sync>,
) {
    std::thread::spawn(move || {
      // Retry until the tap is created: granting Accessibility / Input
      // Monitoring while the app runs must activate capture with no restart.
      loop {
        if !running.load(Ordering::Relaxed) {
            set_capture_state(false, None);
            return;
        }
        let config = config.clone();
        let running = Arc::clone(&running);
        let active_remote = Arc::clone(&active_remote);
        let connected = Arc::clone(&connected);
        let tx = tx.clone();
        let on_switch = Arc::clone(&on_switch);
        // Do not create a tap that silently receives nothing: wait for both
        // permissions, report exactly what is missing, then auto-activate.
        if !is_accessibility_granted() || !is_input_monitoring_granted() {
            let missing = match (is_accessibility_granted(), is_input_monitoring_granted()) {
                (false, false) => "دسترسی‌های Accessibility و Input Monitoring داده نشده‌اند.",
                (false, true) => "دسترسی Accessibility داده نشده است.",
                _ => "دسترسی Input Monitoring داده نشده است.",
            };
            set_capture_state(false, Some(missing.to_string()));
            std::thread::sleep(std::time::Duration::from_millis(1200));
            continue;
        }
        let remote_x = Arc::new(Mutex::new(0.5_f64));
        let remote_y = Arc::new(Mutex::new(0.5_f64));
        let last_x = Arc::new(Mutex::new((screen_w / 2) as f64));
        let last_y = Arc::new(Mutex::new((screen_h / 2) as f64));

        let events = vec![
            CGEventType::MouseMoved,
            CGEventType::LeftMouseDown,
            CGEventType::LeftMouseUp,
            CGEventType::RightMouseDown,
            CGEventType::RightMouseUp,
            CGEventType::ScrollWheel,
            CGEventType::KeyDown,
            CGEventType::KeyUp,
        ];

        let tap = CGEventTap::new(
            CGEventTapLocation::HID,
            CGEventTapPlacement::HeadInsertEventTap,
            CGEventTapOptions::Default,
            events,
            move |_proxy, etype, event| {
                if event.get_integer_value_field(EventField::EVENT_SOURCE_USER_DATA) == INJECT_TAG {
                    return Some(event.to_owned());
                }
                if !running.load(Ordering::Relaxed) {
                    return Some(event.to_owned());
                }

                let is_remote = active_remote.load(Ordering::Relaxed);
                match etype {
                    CGEventType::MouseMoved => {
                        let pt = event.location();
                        if !is_remote {
                            let crossed = match config.secondary_edge {
                                EdgeSide::Right => pt.x >= (screen_w as f64 - 2.0),
                                EdgeSide::Left => pt.x <= 2.0,
                                EdgeSide::Top => pt.y <= 2.0,
                                EdgeSide::Bottom => pt.y >= (screen_h as f64 - 2.0),
                            };
                            if crossed {
                                let (rx, ry) = match config.secondary_edge {
                                    EdgeSide::Right => (0.02, (pt.y / screen_h.max(1) as f64).clamp(0.0, 1.0)),
                                    EdgeSide::Left => (0.98, (pt.y / screen_h.max(1) as f64).clamp(0.0, 1.0)),
                                    EdgeSide::Top => ((pt.x / screen_w.max(1) as f64).clamp(0.0, 1.0), 0.98),
                                    EdgeSide::Bottom => ((pt.x / screen_w.max(1) as f64).clamp(0.0, 1.0), 0.02),
                                };
                                *remote_x.lock().unwrap() = rx;
                                *remote_y.lock().unwrap() = ry;
                                active_remote.store(true, Ordering::Relaxed);
                                (on_switch)(true);
                                let _ = tx.send(WireMessage::MouseMove { x: rx, y: ry });
                                let cx = (screen_w / 2) as f64;
                                let cy = (screen_h / 2) as f64;
                                *last_x.lock().unwrap() = cx;
                                *last_y.lock().unwrap() = cy;
                                let _ = CGDisplay::warp_mouse_cursor_position(CGPoint::new(cx, cy));
                                return None;
                            }
                            return Some(event.to_owned());
                        } else {
                            let cx = (screen_w / 2) as f64;
                            let cy = (screen_h / 2) as f64;
                            // CGWarpMouseCursorPosition(center) re-enters this tap
                            // with a zero delta; swallow it instead of flooding
                            // the wire with duplicate moves.
                            if pt.x == cx && pt.y == cy {
                                return None;
                            }
                            let dx = (pt.x - *last_x.lock().unwrap()) * config.sensitivity;
                            let dy = (pt.y - *last_y.lock().unwrap()) * config.sensitivity;
                            let mut rx = *remote_x.lock().unwrap() + dx / screen_w.max(1) as f64;
                            let mut ry = *remote_y.lock().unwrap() + dy / screen_h.max(1) as f64;

                            let returned = match config.secondary_edge.opposite() {
                                EdgeSide::Left => rx < 0.0,
                                EdgeSide::Right => rx > 1.0,
                                EdgeSide::Top => ry < 0.0,
                                EdgeSide::Bottom => ry > 1.0,
                            };
                            if returned {
                                active_remote.store(false, Ordering::Relaxed);
                                (on_switch)(false);
                                return Some(event.to_owned());
                            }
                            rx = rx.clamp(0.0, 1.0);
                            ry = ry.clamp(0.0, 1.0);
                            *remote_x.lock().unwrap() = rx;
                            *remote_y.lock().unwrap() = ry;
                            let _ = tx.send(WireMessage::MouseMove { x: rx, y: ry });
                            *last_x.lock().unwrap() = cx;
                            *last_y.lock().unwrap() = cy;
                            let _ = CGDisplay::warp_mouse_cursor_position(CGPoint::new(cx, cy));
                            return None;
                        }
                    }
                    CGEventType::LeftMouseDown | CGEventType::LeftMouseUp if is_remote => {
                        let rx = *remote_x.lock().unwrap();
                        let ry = *remote_y.lock().unwrap();
                        let action = if matches!(etype, CGEventType::LeftMouseDown) { "down" } else { "up" };
                        let _ = tx.send(WireMessage::MouseClick { button: "left".into(), action: action.into(), x: rx, y: ry });
                        return None;
                    }
                    CGEventType::RightMouseDown | CGEventType::RightMouseUp if is_remote => {
                        let rx = *remote_x.lock().unwrap();
                        let ry = *remote_y.lock().unwrap();
                        let action = if matches!(etype, CGEventType::RightMouseDown) { "down" } else { "up" };
                        let _ = tx.send(WireMessage::MouseClick { button: "right".into(), action: action.into(), x: rx, y: ry });
                        return None;
                    }
                    CGEventType::ScrollWheel if is_remote => {
                        let dy = event.get_integer_value_field(EventField::SCROLL_WHEEL_EVENT_DELTA_AXIS_1) as i32;
                        let _ = tx.send(WireMessage::MouseScroll { dx: 0, dy });
                        return None;
                    }
                    CGEventType::KeyDown | CGEventType::KeyUp => {
                        let code = event.get_integer_value_field(EventField::KEYBOARD_EVENT_KEYCODE);
                        let is_down = matches!(etype, CGEventType::KeyDown);
                        if code == 100 && is_down && connected.load(Ordering::Relaxed) {
                            let next = !is_remote;
                            active_remote.store(next, Ordering::Relaxed);
                            (on_switch)(next);
                            return None;
                        }
                        if is_remote {
                            if let Some(key_name) = mac_keycode_to_wire(code) {
                                let _ = tx.send(WireMessage::KeyEvent {
                                    key: key_name,
                                    action: if is_down { "down".into() } else { "up".into() },
                                    source_os: "mac".into(),
                                });
                                return None;
                            }
                        }
                    }
                    _ => {}
                }
                Some(event.to_owned())
            },
        );

        match tap {
            Ok(tap) => {
                set_capture_state(true, None);
                unsafe {
                    match tap.mach_port.create_runloop_source(0) {
                        Ok(source) => {
                            let current_loop = CFRunLoop::get_current();
                            current_loop.add_source(&source, kCFRunLoopCommonModes);
                            tap.enable();
                            CFRunLoop::run_current();
                        }
                        Err(_) => set_capture_state(
                            false,
                            Some("ساخت منبع رویداد مک ناموفق بود؛ برنامه را دوباره باز کن.".into()),
                        ),
                    }
                }
                set_capture_state(false, None);
                return;
            }
            Err(_) => {
                let missing = match (
                    is_accessibility_granted(),
                    is_input_monitoring_granted(),
                ) {
                    (false, false) => "دسترسی‌های Accessibility و Input Monitoring داده نشده‌اند.",
                    (false, true) => "دسترسی Accessibility داده نشده است.",
                    (true, false) => "دسترسی Input Monitoring داده نشده است.",
                    (true, true) => "کپچر موس و کیبورد مک فعال نشد؛ هر دو دسترسی را خاموش و روشن کن.",
                };
                set_capture_state(false, Some(missing.to_string()));
                std::thread::sleep(std::time::Duration::from_millis(1200));
            }
        }
      }
    });
}

#[cfg(target_os = "macos")]
pub fn apply_remote_input(msg: &WireMessage, screen_w: u32, screen_h: u32, map_cmd_to_ctrl: bool) {
    let Ok(source) = CGEventSource::new(CGEventSourceStateID::HIDSystemState) else {
        return;
    };

    match msg {
        WireMessage::MouseMove { x, y } => {
            let pt = CGPoint::new(
                x.clamp(0.0, 1.0) * screen_w as f64,
                y.clamp(0.0, 1.0) * screen_h as f64,
            );
            if let Ok(ev) = CGEvent::new_mouse_event(source, CGEventType::MouseMoved, pt, CGMouseButton::Left) {
                ev.set_integer_value_field(EventField::EVENT_SOURCE_USER_DATA, INJECT_TAG);
                ev.post(CGEventTapLocation::HID);
            }
        }
        WireMessage::MouseClick { button, action, x, y } => {
            let pt = CGPoint::new(
                x.clamp(0.0, 1.0) * screen_w as f64,
                y.clamp(0.0, 1.0) * screen_h as f64,
            );
            let (ev_type, btn) = match (button.as_str(), action.as_str()) {
                ("left", "down") => (CGEventType::LeftMouseDown, CGMouseButton::Left),
                ("left", "up") => (CGEventType::LeftMouseUp, CGMouseButton::Left),
                ("right", "down") => (CGEventType::RightMouseDown, CGMouseButton::Right),
                ("right", "up") => (CGEventType::RightMouseUp, CGMouseButton::Right),
                _ => return,
            };
            if let Ok(ev) = CGEvent::new_mouse_event(source, ev_type, pt, btn) {
                ev.set_integer_value_field(EventField::EVENT_SOURCE_USER_DATA, INJECT_TAG);
                ev.post(CGEventTapLocation::HID);
            }
        }
        WireMessage::MouseScroll { dy, .. } => {
            if let Ok(ev) = CGEvent::new_scroll_event(source, ScrollEventUnit::LINE, 1, *dy, 0, 0) {
                ev.set_integer_value_field(EventField::EVENT_SOURCE_USER_DATA, INJECT_TAG);
                ev.post(CGEventTapLocation::HID);
            }
        }
        WireMessage::KeyEvent { key, action, source_os } => {
            if let Some(code) = wire_to_mac_keycode(key, source_os, map_cmd_to_ctrl) {
                let is_down = action == "down";
                if let Ok(ev) = CGEvent::new_keyboard_event(source, code, is_down) {
                    if key == "Meta" || (map_cmd_to_ctrl && source_os == "windows" && key == "Control") {
                        ev.set_flags(if is_down { CGEventFlags::CGEventFlagCommand } else { CGEventFlags::empty() });
                    }
                    ev.set_integer_value_field(EventField::EVENT_SOURCE_USER_DATA, INJECT_TAG);
                    ev.post(CGEventTapLocation::HID);
                }
            }
        }
        _ => {}
    }
    let _ = CGDisplay::main();
}

#[cfg(not(target_os = "macos"))]
pub fn start_controller_hooks(
    _config: KvmConfig,
    _screen_w: u32,
    _screen_h: u32,
    _running: std::sync::Arc<std::sync::atomic::AtomicBool>,
    _active_remote: std::sync::Arc<std::sync::atomic::AtomicBool>,
    _connected: std::sync::Arc<std::sync::atomic::AtomicBool>,
    _tx: tokio::sync::mpsc::UnboundedSender<WireMessage>,
    _on_switch: std::sync::Arc<dyn Fn(bool) + Send + Sync>,
) {}

#[cfg(not(target_os = "macos"))]
pub fn apply_remote_input(_msg: &WireMessage, _screen_w: u32, _screen_h: u32, _map_cmd_to_ctrl: bool) {}
