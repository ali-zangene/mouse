#[cfg(target_os = "windows")]
use std::sync::{
    atomic::{AtomicBool, AtomicI32, Ordering},
    Arc, Mutex, OnceLock,
};
#[cfg(target_os = "windows")]
use tokio::sync::mpsc;
#[cfg(target_os = "windows")]
use windows_sys::Win32::Foundation::{LPARAM, LRESULT, WPARAM};
#[cfg(target_os = "windows")]
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
#[cfg(target_os = "windows")]
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBDINPUT, KEYEVENTF_KEYUP,
    MOUSEEVENTF_ABSOLUTE, MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP, MOUSEEVENTF_MIDDLEDOWN,
    MOUSEEVENTF_MIDDLEUP, MOUSEEVENTF_MOVE, MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP,
    MOUSEEVENTF_WHEEL, MOUSEINPUT, VK_BACK, VK_CAPITAL, VK_CONTROL, VK_DELETE, VK_DOWN, VK_END,
    VK_ESCAPE, VK_F1, VK_F10, VK_F11, VK_F12, VK_F2, VK_F3, VK_F4, VK_F5, VK_F6, VK_F7, VK_F8,
    VK_F9, VK_HOME, VK_LEFT, VK_LWIN, VK_MENU, VK_NEXT, VK_PRIOR, VK_RETURN, VK_RIGHT, VK_SHIFT,
    VK_SPACE, VK_TAB, VK_UP,
};
#[cfg(target_os = "windows")]
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CallNextHookEx, DispatchMessageW, GetMessageW, SetCursorPos, SetWindowsHookExW,
    TranslateMessage, UnhookWindowsHookEx, HC_ACTION, KBDLLHOOKSTRUCT, MSG, MSLLHOOKSTRUCT,
    WH_KEYBOARD_LL, WH_MOUSE_LL, WM_KEYDOWN, WM_KEYUP, WM_LBUTTONDOWN, WM_LBUTTONUP,
    WM_MBUTTONDOWN, WM_MBUTTONUP, WM_MOUSEMOVE, WM_MOUSEWHEEL, WM_RBUTTONDOWN, WM_RBUTTONUP,
    WM_SYSKEYDOWN, WM_SYSKEYUP,
};

use crate::protocol::{EdgeSide, KvmConfig, WireMessage};

const INJECT_TAG: usize = 0x5359_4E43;

#[cfg(target_os = "windows")]
struct HookRuntime {
    tx: mpsc::UnboundedSender<WireMessage>,
    screen_w: i32,
    screen_h: i32,
    edge: EdgeSide,
    sensitivity: f64,
    active_remote: Arc<AtomicBool>,
    connected: Arc<AtomicBool>,
    remote_x: Mutex<f64>,
    remote_y: Mutex<f64>,
    on_switch: Arc<dyn Fn(bool) + Send + Sync>,
}

#[cfg(target_os = "windows")]
static HOOK_STATE: OnceLock<Mutex<Option<HookRuntime>>> = OnceLock::new();
#[cfg(target_os = "windows")]
static LAST_X: AtomicI32 = AtomicI32::new(0);
#[cfg(target_os = "windows")]
static LAST_Y: AtomicI32 = AtomicI32::new(0);

#[cfg(target_os = "windows")]
fn vk_to_wire(vk: u16) -> Option<String> {
    let s = match vk {
        x if x == VK_RETURN => "Enter",
        x if x == VK_TAB => "Tab",
        x if x == VK_SPACE => " ",
        x if x == VK_BACK => "Backspace",
        x if x == VK_DELETE => "Delete",
        x if x == VK_ESCAPE => "Escape",
        x if x == VK_UP => "ArrowUp",
        x if x == VK_DOWN => "ArrowDown",
        x if x == VK_LEFT => "ArrowLeft",
        x if x == VK_RIGHT => "ArrowRight",
        x if x == VK_HOME => "Home",
        x if x == VK_END => "End",
        x if x == VK_PRIOR => "PageUp",
        x if x == VK_NEXT => "PageDown",
        x if x == VK_CAPITAL => "CapsLock",
        x if x == VK_SHIFT => "Shift",
        x if x == VK_CONTROL => "Control",
        x if x == VK_MENU => "Alt",
        x if x == VK_LWIN => "Meta",
        x if x == VK_F1 => "F1",
        x if x == VK_F2 => "F2",
        x if x == VK_F3 => "F3",
        x if x == VK_F4 => "F4",
        x if x == VK_F5 => "F5",
        x if x == VK_F6 => "F6",
        x if x == VK_F7 => "F7",
        x if x == VK_F8 => "F8",
        x if x == VK_F9 => "F9",
        x if x == VK_F10 => "F10",
        x if x == VK_F11 => "F11",
        x if x == VK_F12 => "F12",
        0x41..=0x5A => return Some(((vk as u8 as char).to_ascii_lowercase()).to_string()),
        0x30..=0x39 => return Some((vk as u8 as char).to_string()),
        _ => return None,
    };
    Some(s.to_string())
}

#[cfg(target_os = "windows")]
fn wire_to_vk(key: &str, source_os: &str, map_cmd_to_ctrl: bool) -> Option<u16> {
    if map_cmd_to_ctrl && source_os == "mac" && key == "Meta" {
        return Some(VK_CONTROL);
    }
    match key {
        "Enter" => Some(VK_RETURN),
        "Tab" => Some(VK_TAB),
        " " | "Space" => Some(VK_SPACE),
        "Backspace" => Some(VK_BACK),
        "Delete" => Some(VK_DELETE),
        "Escape" => Some(VK_ESCAPE),
        "ArrowUp" => Some(VK_UP),
        "ArrowDown" => Some(VK_DOWN),
        "ArrowLeft" => Some(VK_LEFT),
        "ArrowRight" => Some(VK_RIGHT),
        "Home" => Some(VK_HOME),
        "End" => Some(VK_END),
        "PageUp" => Some(VK_PRIOR),
        "PageDown" => Some(VK_NEXT),
        "CapsLock" => Some(VK_CAPITAL),
        "Shift" => Some(VK_SHIFT),
        "Control" => Some(VK_CONTROL),
        "Alt" => Some(VK_MENU),
        "Meta" => Some(VK_LWIN),
        "F8" => Some(VK_F8),
        k if k.len() == 1 => {
            let ch = k.chars().next()?.to_ascii_uppercase();
            if ch.is_ascii_alphanumeric() {
                Some(ch as u16)
            } else {
                None
            }
        }
        _ => None,
    }
}

#[cfg(target_os = "windows")]
unsafe extern "system" fn mouse_hook_proc(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    if code == HC_ACTION as i32 {
        let info = &*(lparam as *const MSLLHOOKSTRUCT);
        if info.dwExtraInfo != INJECT_TAG {
            if let Some(lock) = HOOK_STATE.get() {
                if let Ok(guard) = lock.lock() {
                    if let Some(rt) = guard.as_ref() {
                        let msg_id = wparam as u32;
                        let is_remote = rt.active_remote.load(Ordering::Relaxed);

                        if msg_id == WM_MOUSEMOVE {
                            let x = info.pt.x;
                            let y = info.pt.y;
                            if !is_remote {
                                // Never trap the cursor with no peer connected.
                                if !rt.connected.load(Ordering::Relaxed) {
                                    return CallNextHookEx(std::ptr::null_mut(), code, wparam, lparam);
                                }
                                let crossed = match rt.edge {
                                    EdgeSide::Right => x >= rt.screen_w - 2,
                                    EdgeSide::Left => x <= 2,
                                    EdgeSide::Top => y <= 2,
                                    EdgeSide::Bottom => y >= rt.screen_h - 2,
                                };
                                if crossed {
                                    let (rx, ry) = match rt.edge {
                                        EdgeSide::Right => (0.02, (y as f64 / rt.screen_h.max(1) as f64).clamp(0.0, 1.0)),
                                        EdgeSide::Left => (0.98, (y as f64 / rt.screen_h.max(1) as f64).clamp(0.0, 1.0)),
                                        EdgeSide::Top => ((x as f64 / rt.screen_w.max(1) as f64).clamp(0.0, 1.0), 0.98),
                                        EdgeSide::Bottom => ((x as f64 / rt.screen_w.max(1) as f64).clamp(0.0, 1.0), 0.02),
                                    };
                                    *rt.remote_x.lock().unwrap() = rx;
                                    *rt.remote_y.lock().unwrap() = ry;
                                    rt.active_remote.store(true, Ordering::Relaxed);
                                    (rt.on_switch)(true);
                                    let _ = rt.tx.send(WireMessage::MouseMove { x: rx, y: ry });
                                    let cx = rt.screen_w / 2;
                                    let cy = rt.screen_h / 2;
                                    LAST_X.store(cx, Ordering::Relaxed);
                                    LAST_Y.store(cy, Ordering::Relaxed);
                                    SetCursorPos(cx, cy);
                                    return 1;
                                }
                            } else {
                                let cx = rt.screen_w / 2;
                                let cy = rt.screen_h / 2;
                                // SetCursorPos(center) below re-enters this hook with a
                                // zero delta; swallow it instead of flooding the wire
                                // with duplicate moves.
                                if x == cx && y == cy {
                                    return 1;
                                }
                                let dx = (x - LAST_X.load(Ordering::Relaxed)) as f64 * rt.sensitivity;
                                let dy = (y - LAST_Y.load(Ordering::Relaxed)) as f64 * rt.sensitivity;
                                let mut rx = *rt.remote_x.lock().unwrap() + dx / rt.screen_w.max(1) as f64;
                                let mut ry = *rt.remote_y.lock().unwrap() + dy / rt.screen_h.max(1) as f64;

                                let returned = match rt.edge.opposite() {
                                    EdgeSide::Left => rx < 0.0,
                                    EdgeSide::Right => rx > 1.0,
                                    EdgeSide::Top => ry < 0.0,
                                    EdgeSide::Bottom => ry > 1.0,
                                };
                                if returned {
                                    rt.active_remote.store(false, Ordering::Relaxed);
                                    (rt.on_switch)(false);
                                    return 0;
                                }
                                rx = rx.clamp(0.0, 1.0);
                                ry = ry.clamp(0.0, 1.0);
                                *rt.remote_x.lock().unwrap() = rx;
                                *rt.remote_y.lock().unwrap() = ry;
                                let _ = rt.tx.send(WireMessage::MouseMove { x: rx, y: ry });
                                LAST_X.store(cx, Ordering::Relaxed);
                                LAST_Y.store(cy, Ordering::Relaxed);
                                SetCursorPos(cx, cy);
                                return 1;
                            }
                        } else if is_remote {
                            let rx = *rt.remote_x.lock().unwrap();
                            let ry = *rt.remote_y.lock().unwrap();
                            match msg_id {
                                WM_LBUTTONDOWN => { let _ = rt.tx.send(WireMessage::MouseClick { button: "left".into(), action: "down".into(), x: rx, y: ry }); return 1; }
                                WM_LBUTTONUP => { let _ = rt.tx.send(WireMessage::MouseClick { button: "left".into(), action: "up".into(), x: rx, y: ry }); return 1; }
                                WM_RBUTTONDOWN => { let _ = rt.tx.send(WireMessage::MouseClick { button: "right".into(), action: "down".into(), x: rx, y: ry }); return 1; }
                                WM_RBUTTONUP => { let _ = rt.tx.send(WireMessage::MouseClick { button: "right".into(), action: "up".into(), x: rx, y: ry }); return 1; }
                                WM_MBUTTONDOWN => { let _ = rt.tx.send(WireMessage::MouseClick { button: "middle".into(), action: "down".into(), x: rx, y: ry }); return 1; }
                                WM_MBUTTONUP => { let _ = rt.tx.send(WireMessage::MouseClick { button: "middle".into(), action: "up".into(), x: rx, y: ry }); return 1; }
                                WM_MOUSEWHEEL => {
                                    let delta = ((info.mouseData >> 16) as i16) / 120;
                                    let _ = rt.tx.send(WireMessage::MouseScroll { dx: 0, dy: delta as i32 });
                                    return 1;
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
        }
    }
    CallNextHookEx(std::ptr::null_mut(), code, wparam, lparam)
}

#[cfg(target_os = "windows")]
unsafe extern "system" fn keyboard_hook_proc(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    if code == HC_ACTION as i32 {
        let info = &*(lparam as *const KBDLLHOOKSTRUCT);
        if info.dwExtraInfo != INJECT_TAG {
            if let Some(lock) = HOOK_STATE.get() {
                if let Ok(guard) = lock.lock() {
                    if let Some(rt) = guard.as_ref() {
                        let msg_id = wparam as u32;
                        let is_down = msg_id == WM_KEYDOWN || msg_id == WM_SYSKEYDOWN;
                        let is_up = msg_id == WM_KEYUP || msg_id == WM_SYSKEYUP;
                        let vk = info.vkCode as u16;

                        if vk == VK_F8 && is_down && rt.connected.load(Ordering::Relaxed) {
                            let next = !rt.active_remote.load(Ordering::Relaxed);
                            rt.active_remote.store(next, Ordering::Relaxed);
                            (rt.on_switch)(next);
                            return 1;
                        }

                        if rt.active_remote.load(Ordering::Relaxed) && (is_down || is_up) {
                            if let Some(key_name) = vk_to_wire(vk) {
                                let _ = rt.tx.send(WireMessage::KeyEvent {
                                    key: key_name,
                                    action: if is_down { "down".into() } else { "up".into() },
                                    source_os: "windows".into(),
                                });
                                return 1;
                            }
                        }
                    }
                }
            }
        }
    }
    CallNextHookEx(std::ptr::null_mut(), code, wparam, lparam)
}

#[cfg(target_os = "windows")]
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
    let lock = HOOK_STATE.get_or_init(|| Mutex::new(None));
    *lock.lock().unwrap() = Some(HookRuntime {
        tx,
        screen_w: screen_w as i32,
        screen_h: screen_h as i32,
        edge: config.secondary_edge,
        sensitivity: config.sensitivity,
        active_remote,
        connected,
        remote_x: Mutex::new(0.5),
        remote_y: Mutex::new(0.5),
        on_switch,
    });

    std::thread::spawn(move || unsafe {
        let hmod = GetModuleHandleW(std::ptr::null());
        let m_hook = SetWindowsHookExW(WH_MOUSE_LL, Some(mouse_hook_proc), hmod, 0);
        let k_hook = SetWindowsHookExW(WH_KEYBOARD_LL, Some(keyboard_hook_proc), hmod, 0);
        if m_hook.is_null() || k_hook.is_null() {
            crate::input_macos::set_capture_state(
                false,
                Some("نصب هوک موس و کیبورد ویندوز ناموفق بود؛ برنامه را با دسترسی مدیر اجرا کن.".into()),
            );
        } else {
            crate::input_macos::set_capture_state(true, None);
        }
        let mut msg: MSG = std::mem::zeroed();
        while running.load(Ordering::Relaxed) && GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        if !m_hook.is_null() {
            UnhookWindowsHookEx(m_hook);
        }
        if !k_hook.is_null() {
            UnhookWindowsHookEx(k_hook);
        }
    });
}

#[cfg(target_os = "windows")]
pub fn apply_remote_input(msg: &WireMessage, screen_w: u32, screen_h: u32, map_cmd_to_ctrl: bool) {
    unsafe {
        match msg {
            WireMessage::MouseMove { x, y } => {
                let abs_x = (x.clamp(0.0, 1.0) * 65535.0) as i32;
                let abs_y = (y.clamp(0.0, 1.0) * 65535.0) as i32;
                let input = INPUT {
                    r#type: INPUT_MOUSE,
                    Anonymous: INPUT_0 {
                        mi: MOUSEINPUT {
                            dx: abs_x,
                            dy: abs_y,
                            mouseData: 0,
                            dwFlags: MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE,
                            time: 0,
                            dwExtraInfo: INJECT_TAG,
                        },
                    },
                };
                SendInput(1, &input, std::mem::size_of::<INPUT>() as i32);
                let _ = (screen_w, screen_h);
            }
            WireMessage::MouseClick { button, action, .. } => {
                let flag = match (button.as_str(), action.as_str()) {
                    ("left", "down") => MOUSEEVENTF_LEFTDOWN,
                    ("left", "up") => MOUSEEVENTF_LEFTUP,
                    ("right", "down") => MOUSEEVENTF_RIGHTDOWN,
                    ("right", "up") => MOUSEEVENTF_RIGHTUP,
                    ("middle", "down") => MOUSEEVENTF_MIDDLEDOWN,
                    ("middle", "up") => MOUSEEVENTF_MIDDLEUP,
                    _ => return,
                };
                let input = INPUT {
                    r#type: INPUT_MOUSE,
                    Anonymous: INPUT_0 {
                        mi: MOUSEINPUT {
                            dx: 0,
                            dy: 0,
                            mouseData: 0,
                            dwFlags: flag,
                            time: 0,
                            dwExtraInfo: INJECT_TAG,
                        },
                    },
                };
                SendInput(1, &input, std::mem::size_of::<INPUT>() as i32);
            }
            WireMessage::MouseScroll { dy, .. } => {
                let input = INPUT {
                    r#type: INPUT_MOUSE,
                    Anonymous: INPUT_0 {
                        mi: MOUSEINPUT {
                            dx: 0,
                            dy: 0,
                            mouseData: (*dy * 120) as u32,
                            dwFlags: MOUSEEVENTF_WHEEL,
                            time: 0,
                            dwExtraInfo: INJECT_TAG,
                        },
                    },
                };
                SendInput(1, &input, std::mem::size_of::<INPUT>() as i32);
            }
            WireMessage::KeyEvent { key, action, source_os } => {
                if let Some(vk) = wire_to_vk(key, source_os, map_cmd_to_ctrl) {
                    let flags = if action == "up" { KEYEVENTF_KEYUP } else { 0 };
                    let input = INPUT {
                        r#type: INPUT_KEYBOARD,
                        Anonymous: INPUT_0 {
                            ki: KEYBDINPUT {
                                wVk: vk,
                                wScan: 0,
                                dwFlags: flags,
                                time: 0,
                                dwExtraInfo: INJECT_TAG,
                            },
                        },
                    };
                    SendInput(1, &input, std::mem::size_of::<INPUT>() as i32);
                }
            }
            _ => {}
        }
    }
}

#[cfg(not(target_os = "windows"))]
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

#[cfg(not(target_os = "windows"))]
pub fn apply_remote_input(_msg: &WireMessage, _screen_w: u32, _screen_h: u32, _map_cmd_to_ctrl: bool) {}
