#[cfg(target_os = "windows")]
use std::sync::{
    atomic::{AtomicBool, Ordering},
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
    MOUSEEVENTF_MIDDLEUP, MOUSEEVENTF_HWHEEL, MOUSEEVENTF_MOVE, MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP,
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
    WM_MBUTTONDOWN, WM_MBUTTONUP, WM_MOUSEHWHEEL, WM_MOUSEMOVE, WM_MOUSEWHEEL, WM_RBUTTONDOWN, WM_RBUTTONUP,
    WM_SYSKEYDOWN, WM_SYSKEYUP,
};

use crate::protocol::{EdgeSide, KvmConfig, WireMessage};
#[cfg(target_os = "windows")]
use crate::protocol::scaled_delta;

const INJECT_TAG: usize = 0x5359_4E43;

#[cfg(target_os = "windows")]
struct HookRuntime {
    tx: mpsc::Sender<WireMessage>,
    screen_w: i32,
    screen_h: i32,
    edge: EdgeSide,
    sensitivity: f64,
    active_remote: Arc<AtomicBool>,
    connected: Arc<AtomicBool>,
    remote_x: f64,
    remote_y: f64,
    last_x: i32,
    last_y: i32,
    on_switch: Arc<dyn Fn(bool) + Send + Sync>,
}

// ONE hook thread for the whole app lifetime. The old code spawned a new
// hook thread on every start/restart while the previous thread stayed
// blocked in GetMessageW forever, so hooks stacked up and the app hung
// (Not Responding) after a few reconnects. Now start/stop only swap the
// runtime state; with no runtime the hooks pass everything through.
#[cfg(target_os = "windows")]
static HOOK_STATE: OnceLock<Mutex<Option<HookRuntime>>> = OnceLock::new();
#[cfg(target_os = "windows")]
static HOOK_THREAD_STARTED: AtomicBool = AtomicBool::new(false);

/// Side effects collected while holding the state lock, executed AFTER the
/// lock is dropped. Calling on_switch (Tauri emit) or SetCursorPos (which
/// re-enters this hook) while holding the lock could deadlock the hook
/// thread — the other half of the Not Responding bug.
#[cfg(target_os = "windows")]
struct HookAction {
    swallow: bool,
    tx: Option<mpsc::Sender<WireMessage>>,
    switch: Option<(Arc<dyn Fn(bool) + Send + Sync>, bool)>,
    messages: Vec<WireMessage>,
    warp_center: Option<(i32, i32)>,
}

#[cfg(target_os = "windows")]
impl HookAction {
    fn pass() -> Self {
        Self { swallow: false, tx: None, switch: None, messages: Vec::new(), warp_center: None }
    }
    fn execute(self) {
        if let Some((cb, is_remote)) = self.switch {
            cb(is_remote);
        }
        if let Some(tx) = self.tx {
            for msg in self.messages {
                // Bounded channel + try_send: never block the low-level hook
                // on a stalled network; stale moves are dropped, not queued.
                let _ = tx.try_send(msg);
            }
        }
        if let Some((cx, cy)) = self.warp_center {
            unsafe { SetCursorPos(cx, cy) };
        }
    }
}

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
    if code != HC_ACTION as i32 {
        return CallNextHookEx(std::ptr::null_mut(), code, wparam, lparam);
    }
    let info = &*(lparam as *const MSLLHOOKSTRUCT);
    if info.dwExtraInfo == INJECT_TAG {
        return CallNextHookEx(std::ptr::null_mut(), code, wparam, lparam);
    }
    // Never block a low-level hook waiting for the lock: Windows removes
    // slow hooks and the app looks hung. If contended, pass this event on.
    let Some(lock) = HOOK_STATE.get() else {
        return CallNextHookEx(std::ptr::null_mut(), code, wparam, lparam);
    };
    let Ok(mut guard) = lock.try_lock() else {
        return CallNextHookEx(std::ptr::null_mut(), code, wparam, lparam);
    };
    let Some(rt) = guard.as_mut() else {
        return CallNextHookEx(std::ptr::null_mut(), code, wparam, lparam);
    };

    let msg_id = wparam as u32;
    let is_remote = rt.active_remote.load(Ordering::Relaxed);
    let cx = rt.screen_w / 2;
    let cy = rt.screen_h / 2;
    let mut action = HookAction::pass();
    action.tx = Some(rt.tx.clone());

    if msg_id == WM_MOUSEMOVE {
        let (x, y) = (info.pt.x, info.pt.y);
        if !is_remote {
            if rt.connected.load(Ordering::Relaxed) {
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
                    rt.remote_x = rx;
                    rt.remote_y = ry;
                    rt.last_x = cx;
                    rt.last_y = cy;
                    rt.active_remote.store(true, Ordering::Relaxed);
                    action.switch = Some((Arc::clone(&rt.on_switch), true));
                    action.messages.push(WireMessage::MouseMove { x: rx, y: ry });
                    action.warp_center = Some((cx, cy));
                    action.swallow = true;
                }
            }
        } else if !rt.connected.load(Ordering::Relaxed) {
            // Link died while controlling the peer: free the cursor at once
            // instead of trapping it until the app is closed.
            rt.active_remote.store(false, Ordering::Relaxed);
            action.switch = Some((Arc::clone(&rt.on_switch), false));
        } else if x == cx && y == cy {
            action.swallow = true; // SetCursorPos(center) echo
        } else {
            let (sdx, sdy) = scaled_delta(
                (x - rt.last_x) as f64,
                (y - rt.last_y) as f64,
                rt.sensitivity,
            );
            let mut rx = rt.remote_x + sdx / rt.screen_w.max(1) as f64;
            let mut ry = rt.remote_y + sdy / rt.screen_h.max(1) as f64;
            let returned = match rt.edge.opposite() {
                EdgeSide::Left => rx < 0.0,
                EdgeSide::Right => rx > 1.0,
                EdgeSide::Top => ry < 0.0,
                EdgeSide::Bottom => ry > 1.0,
            };
            if returned {
                rt.active_remote.store(false, Ordering::Relaxed);
                action.switch = Some((Arc::clone(&rt.on_switch), false));
            } else {
                rx = rx.clamp(0.0, 1.0);
                ry = ry.clamp(0.0, 1.0);
                rt.remote_x = rx;
                rt.remote_y = ry;
                rt.last_x = cx;
                rt.last_y = cy;
                action.messages.push(WireMessage::MouseMove { x: rx, y: ry });
                action.warp_center = Some((cx, cy));
                action.swallow = true;
            }
        }
    } else if is_remote {
        if !rt.connected.load(Ordering::Relaxed) {
            rt.active_remote.store(false, Ordering::Relaxed);
            action.switch = Some((Arc::clone(&rt.on_switch), false));
        } else {
            let (rx, ry) = (rt.remote_x, rt.remote_y);
            let click = |button: &str, act: &str| WireMessage::MouseClick {
                button: button.into(), action: act.into(), x: rx, y: ry,
            };
            match msg_id {
                WM_LBUTTONDOWN => { action.messages.push(click("left", "down")); action.swallow = true; }
                WM_LBUTTONUP => { action.messages.push(click("left", "up")); action.swallow = true; }
                WM_RBUTTONDOWN => { action.messages.push(click("right", "down")); action.swallow = true; }
                WM_RBUTTONUP => { action.messages.push(click("right", "up")); action.swallow = true; }
                WM_MBUTTONDOWN => { action.messages.push(click("middle", "down")); action.swallow = true; }
                WM_MBUTTONUP => { action.messages.push(click("middle", "up")); action.swallow = true; }
                WM_MOUSEWHEEL | WM_MOUSEHWHEEL => {
                    let raw = (info.mouseData >> 16) as i16 as i32;
                    let delta = if raw / 120 == 0 && raw != 0 { raw.signum() } else { raw / 120 };
                    let (dx, dy) = if msg_id == WM_MOUSEHWHEEL { (delta, 0) } else { (0, delta) };
                    action.messages.push(WireMessage::MouseScroll { dx, dy });
                    action.swallow = true;
                }
                _ => {}
            }
        }
    }

    drop(guard);
    let swallow = action.swallow;
    action.execute();
    if swallow { 1 } else { CallNextHookEx(std::ptr::null_mut(), code, wparam, lparam) }
}

#[cfg(target_os = "windows")]
unsafe extern "system" fn keyboard_hook_proc(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    if code != HC_ACTION as i32 {
        return CallNextHookEx(std::ptr::null_mut(), code, wparam, lparam);
    }
    let info = &*(lparam as *const KBDLLHOOKSTRUCT);
    if info.dwExtraInfo == INJECT_TAG {
        return CallNextHookEx(std::ptr::null_mut(), code, wparam, lparam);
    }
    let Some(lock) = HOOK_STATE.get() else {
        return CallNextHookEx(std::ptr::null_mut(), code, wparam, lparam);
    };
    let Ok(mut guard) = lock.try_lock() else {
        return CallNextHookEx(std::ptr::null_mut(), code, wparam, lparam);
    };
    let Some(rt) = guard.as_mut() else {
        return CallNextHookEx(std::ptr::null_mut(), code, wparam, lparam);
    };

    let msg_id = wparam as u32;
    let is_down = msg_id == WM_KEYDOWN || msg_id == WM_SYSKEYDOWN;
    let is_up = msg_id == WM_KEYUP || msg_id == WM_SYSKEYUP;
    let vk = info.vkCode as u16;
    let mut action = HookAction::pass();
    action.tx = Some(rt.tx.clone());

    if vk == VK_F8 && is_down && rt.connected.load(Ordering::Relaxed) {
        let next = !rt.active_remote.load(Ordering::Relaxed);
        rt.active_remote.store(next, Ordering::Relaxed);
        action.switch = Some((Arc::clone(&rt.on_switch), next));
        action.swallow = true;
    } else if rt.active_remote.load(Ordering::Relaxed) && (is_down || is_up) {
        if !rt.connected.load(Ordering::Relaxed) {
            rt.active_remote.store(false, Ordering::Relaxed);
            action.switch = Some((Arc::clone(&rt.on_switch), false));
        } else if let Some(key_name) = vk_to_wire(vk) {
            action.messages.push(WireMessage::KeyEvent {
                key: key_name,
                action: if is_down { "down".into() } else { "up".into() },
                source_os: "windows".into(),
            });
            action.swallow = true;
        }
    }

    drop(guard);
    let swallow = action.swallow;
    action.execute();
    if swallow { 1 } else { CallNextHookEx(std::ptr::null_mut(), code, wparam, lparam) }
}

#[cfg(target_os = "windows")]
pub fn start_controller_hooks(
    config: KvmConfig,
    screen_w: u32,
    screen_h: u32,
    _running: Arc<AtomicBool>,
    active_remote: Arc<AtomicBool>,
    connected: Arc<AtomicBool>,
    tx: mpsc::Sender<WireMessage>,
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
        remote_x: 0.5,
        remote_y: 0.5,
        last_x: (screen_w / 2) as i32,
        last_y: (screen_h / 2) as i32,
        on_switch,
    });

    if HOOK_THREAD_STARTED.swap(true, Ordering::SeqCst) {
        return; // persistent hook thread already running; state swap is enough
    }
    std::thread::spawn(move || unsafe {
        let hmod = GetModuleHandleW(std::ptr::null());
        let m_hook = SetWindowsHookExW(WH_MOUSE_LL, Some(mouse_hook_proc), hmod, 0);
        let k_hook = SetWindowsHookExW(WH_KEYBOARD_LL, Some(keyboard_hook_proc), hmod, 0);
        if m_hook.is_null() || k_hook.is_null() {
            crate::input_macos::set_capture_state(
                false,
                Some("نصب هوک موس و کیبورد ویندوز ناموفق بود؛ برنامه را با دسترسی مدیر اجرا کن.".into()),
            );
            if !m_hook.is_null() { UnhookWindowsHookEx(m_hook); }
            if !k_hook.is_null() { UnhookWindowsHookEx(k_hook); }
            HOOK_THREAD_STARTED.store(false, Ordering::SeqCst);
            return;
        }
        crate::input_macos::set_capture_state(true, None);
        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        UnhookWindowsHookEx(m_hook);
        UnhookWindowsHookEx(k_hook);
        HOOK_THREAD_STARTED.store(false, Ordering::SeqCst);
    });
}

#[cfg(target_os = "windows")]
pub fn stop_controller_hooks() {
    if let Some(lock) = HOOK_STATE.get() {
        *lock.lock().unwrap() = None;
    }
}

/// Layout chosen by the initiating computer; applied live, no restart.
#[cfg(target_os = "windows")]
pub fn set_edge(edge: EdgeSide) {
    if let Some(lock) = HOOK_STATE.get() {
        if let Some(rt) = lock.lock().unwrap().as_mut() {
            rt.edge = edge;
        }
    }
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
            WireMessage::MouseScroll { dx, dy } => {
                let (amount, flag) = if *dx != 0 {
                    (*dx * 120, MOUSEEVENTF_HWHEEL)
                } else {
                    (*dy * 120, MOUSEEVENTF_WHEEL)
                };
                let input = INPUT {
                    r#type: INPUT_MOUSE,
                    Anonymous: INPUT_0 {
                        mi: MOUSEINPUT {
                            dx: 0,
                            dy: 0,
                            mouseData: amount as u32,
                            dwFlags: flag,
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
    _tx: tokio::sync::mpsc::Sender<WireMessage>,
    _on_switch: std::sync::Arc<dyn Fn(bool) + Send + Sync>,
) {}

#[cfg(not(target_os = "windows"))]
pub fn stop_controller_hooks() {}

#[cfg(not(target_os = "windows"))]
pub fn set_edge(_edge: EdgeSide) {}

#[cfg(not(target_os = "windows"))]
pub fn apply_remote_input(_msg: &WireMessage, _screen_w: u32, _screen_h: u32, _map_cmd_to_ctrl: bool) {}
