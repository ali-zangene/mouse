mod clipboard;
mod discovery;
mod input_macos;
mod input_windows;
mod network;
mod protocol;
mod security;
mod updater;

use display_info::DisplayInfo;
use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    Arc, Mutex,
};
use tauri::{AppHandle, Emitter, Manager, State};
use tokio::sync::mpsc;

use crate::clipboard::ClipboardBridge;
use crate::protocol::{
    default_sensitivity, DeviceRole, KvmConfig, KvmRuntimeStatus, OsType, PermissionsStatus,
    SystemInfo, WireMessage,
};
use crate::security::DeviceIdentity;

struct AppRuntime {
    peers: discovery::PeerMap,
    role: Arc<Mutex<String>>,
    generation: Arc<AtomicU64>,
    hook_running: Mutex<Option<Arc<AtomicBool>>>,
    active_remote: Arc<AtomicBool>,
    connected: Arc<AtomicBool>,
    identity: Arc<DeviceIdentity>,
    status: Arc<Mutex<KvmRuntimeStatus>>,
}

impl AppRuntime {
    fn new(identity: Arc<DeviceIdentity>) -> Self {
        Self {
            peers: Arc::new(Mutex::new(std::collections::HashMap::new())),
            role: Arc::new(Mutex::new("controller".to_string())),
            generation: Arc::new(AtomicU64::new(0)),
            hook_running: Mutex::new(None),
            active_remote: Arc::new(AtomicBool::new(false)),
            connected: Arc::new(AtomicBool::new(false)),
            identity,
            status: Arc::new(Mutex::new(KvmRuntimeStatus {
                running: false,
                connected: false,
                encrypted: false,
                cipher_suite: "X25519 + Ed25519 + ChaCha20-Poly1305".to_string(),
                active_target: "local".to_string(),
                peer_count: 0,
                latency_us: None,
                latency_ms: None,
                endpoint: String::new(),
                peer_fingerprint: None,
                last_event: "آماده اتصال مستقیم و آفلاین".to_string(),
            })),
        }
    }
}

fn current_os() -> OsType {
    if cfg!(target_os = "macos") {
        OsType::Mac
    } else {
        OsType::Windows
    }
}

fn primary_screen_size() -> (u32, u32) {
    if let Ok(displays) = DisplayInfo::all() {
        if let Some(primary) = displays
            .into_iter()
            .find(|d| d.is_primary)
            .or_else(|| DisplayInfo::all().ok()?.into_iter().next())
        {
            return (primary.width.max(800), primary.height.max(600));
        }
    }
    (1920, 1080)
}

#[tauri::command]
fn get_system_info(state: State<'_, AppRuntime>) -> SystemInfo {
    let (w, h) = primary_screen_size();
    let device_name = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| match current_os() {
            OsType::Mac => "Mac".to_string(),
            OsType::Windows => "Windows PC".to_string(),
        });

    SystemInfo {
        os: current_os(),
        device_name,
        local_ip: network::detect_local_wifi_ip(),
        screen_width: w,
        screen_height: h,
        accessibility_granted: input_macos::is_accessibility_granted(),
        input_monitoring_granted: input_macos::is_input_monitoring_granted(),
        local_fingerprint: state.identity.fingerprint.clone(),
        trusted_peer_fingerprint: state.identity.trusted_fingerprint(),
    }
}

#[tauri::command]
fn reset_trusted_peer(state: State<'_, AppRuntime>) -> Option<String> {
    state.identity.clear_trusted_peer();
    state.identity.trusted_fingerprint()
}

#[tauri::command]
fn open_accessibility_settings() {
    input_macos::open_accessibility_settings();
}

#[tauri::command]
fn open_input_monitoring_settings() {
    input_macos::open_input_monitoring_settings();
}

#[tauri::command]
fn request_permissions() -> PermissionsStatus {
    input_macos::request_permissions();
    get_permissions()
}

#[tauri::command]
fn get_permissions() -> PermissionsStatus {
    PermissionsStatus {
        os: current_os(),
        accessibility_granted: input_macos::is_accessibility_granted(),
        input_monitoring_granted: input_macos::is_input_monitoring_granted(),
        capture_active: input_macos::capture_active(),
        capture_error: input_macos::capture_error(),
    }
}

#[tauri::command]
fn hide_to_tray(app: AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.hide();
    }
}

#[tauri::command]
fn get_peers(state: State<'_, AppRuntime>) -> Vec<discovery::PeerInfo> {
    let mut v: Vec<discovery::PeerInfo> =
        state.peers.lock().unwrap().values().cloned().collect();
    v.sort_by(|a, b| a.name.cmp(&b.name));
    v
}

#[tauri::command]
fn get_kvm_status(state: State<'_, AppRuntime>) -> KvmRuntimeStatus {
    state.status.lock().unwrap().clone()
}

#[tauri::command]
fn stop_kvm(app: AppHandle, state: State<'_, AppRuntime>) -> KvmRuntimeStatus {
    state.generation.fetch_add(1, Ordering::SeqCst);
    if let Some(old) = state.hook_running.lock().unwrap().take() {
        old.store(false, Ordering::SeqCst);
    }
    state.active_remote.store(false, Ordering::SeqCst);
    state.connected.store(false, Ordering::SeqCst);
    #[cfg(target_os = "windows")]
    input_windows::stop_controller_hooks();
    #[cfg(target_os = "macos")]
    input_macos::stop_controller_hooks();
    let mut st = state.status.lock().unwrap();
    st.running = false;
    st.connected = false;
    st.encrypted = false;
    st.peer_count = 0;
    st.active_target = "local".to_string();
    st.latency_us = None;
    st.latency_ms = None;
    st.peer_fingerprint = None;
    st.last_event = "متوقف شد — کلیدهای نشست از حافظه پاک شدند".to_string();
    let snapshot = st.clone();
    let _ = app.emit("kvm://status", &snapshot);
    snapshot
}

#[tauri::command]
fn start_kvm(app: AppHandle, state: State<'_, AppRuntime>, mut config: KvmConfig) -> KvmRuntimeStatus {
    // Per-direction pointer gain: the Mac default (2.2) fixes the crawling
    // cursor on Windows; the UI slider sends an explicit value per computer.
    if !config.sensitivity.is_finite() || config.sensitivity <= 0.0 {
        config.sensitivity = default_sensitivity(config.local_os);
    }
    config.sensitivity = config.sensitivity.clamp(0.25, 5.0);
    *state.role.lock().unwrap() = match config.role {
        DeviceRole::Controller => "controller".to_string(),
        DeviceRole::Receiver => "receiver".to_string(),
    };
    // New session generation: every task/hook from the previous session
    // sees itself as dead and exits instead of fighting the new session.
    let mine = state.generation.fetch_add(1, Ordering::SeqCst) + 1;
    let session = network::Session::new(Arc::clone(&state.generation), mine);
    let running = Arc::new(AtomicBool::new(true));
    if let Some(old) = state.hook_running.lock().unwrap().replace(Arc::clone(&running)) {
        old.store(false, Ordering::SeqCst);
    }
    state.active_remote.store(false, Ordering::SeqCst);
    let active_remote = Arc::clone(&state.active_remote);
    let connected_flag = Arc::clone(&state.connected);
    connected_flag.store(false, Ordering::SeqCst);
    let identity = Arc::clone(&state.identity);

    let (screen_w, screen_h) = primary_screen_size();
    let local_ip = network::detect_local_wifi_ip();

    let endpoint = if config.role == DeviceRole::Controller {
        format!("{local_ip}:{}", config.lan_port)
    } else {
        config.server_url.clone()
    };

    {
        let mut st = state.status.lock().unwrap();
        st.running = true;
        st.connected = false;
        st.encrypted = false;
        st.peer_count = 0;
        st.endpoint = endpoint.clone();
        st.last_event = "در حال راه‌اندازی هسته امن Rust (بدون اینترنت)...".to_string();
    }

    let (outbound_tx, outbound_rx) = mpsc::channel::<WireMessage>(512);
    let (inbound_tx, mut inbound_rx) = mpsc::unbounded_channel::<WireMessage>();
    let clipboard = Arc::new(ClipboardBridge::new());

    let app_handle = app.clone();
    let status_arc = Arc::clone(&state.status);
    let switch_tx = outbound_tx.clone();
    let on_switch: Arc<dyn Fn(bool) + Send + Sync> = Arc::new(move |is_remote| {
        // Tell the other computer too, so BOTH sides show the portal popup
        // the moment the cursor crosses the edge (TwinDesk-style).
        let _ = switch_tx.try_send(WireMessage::ScreenSwitch {
            target: if is_remote { "remote".into() } else { "local".into() },
        });
        let mut st = status_arc.lock().unwrap();
        st.active_target = if is_remote { "remote".into() } else { "local".into() };
        st.last_event = if is_remote {
            "کنترل روی سیستم دوم فعال است (رمزگذاری‌شده)".into()
        } else {
            "کنترل روی این سیستم فعال است".into()
        };
        let _ = app_handle.emit("kvm://status", st.clone());
        let _ = app_handle.emit(
            "kvm://portal",
            serde_json::json!({ "kind": if is_remote { "out" } else { "back" } }),
        );
    });

    // True bidirectional: BOTH computers capture local mouse/keyboard and
    // BOTH apply remote input. Role only picks who dials the TCP connection;
    // the encrypted wire itself is full-duplex.
    #[cfg(target_os = "windows")]
    input_windows::start_controller_hooks(
        config.clone(),
        screen_w,
        screen_h,
        Arc::clone(&running),
        Arc::clone(&active_remote),
        Arc::clone(&connected_flag),
        outbound_tx.clone(),
        Arc::clone(&on_switch),
    );

    #[cfg(target_os = "macos")]
    input_macos::start_controller_hooks(
        config.clone(),
        screen_w,
        screen_h,
        Arc::clone(&running),
        Arc::clone(&active_remote),
        Arc::clone(&connected_flag),
        outbound_tx.clone(),
        Arc::clone(&on_switch),
    );

    let status_for_net = Arc::clone(&state.status);
    let connected_for_net = Arc::clone(&connected_flag);
    let active_for_net = Arc::clone(&active_remote);
    let layout_tx = outbound_tx.clone();
    let layout_edge = config.secondary_edge;
    let is_initiator = config.role == DeviceRole::Receiver;
    let layout_sent = Arc::new(AtomicBool::new(false));
    let app_for_net = app.clone();
    let status_cb: network::StatusCallback =
        Arc::new(move |connected, encrypted, latency_us, peer_fp, msg| {
            connected_for_net.store(connected, Ordering::SeqCst);
            if connected {
                // The computer that initiated the connection picked the
                // direction in the modal; tell the peer once per connection
                // so it applies the opposite edge automatically.
                if is_initiator && !layout_sent.swap(true, Ordering::SeqCst) {
                    let _ = layout_tx.try_send(WireMessage::LayoutSync { edge: layout_edge });
                }
            } else {
                layout_sent.store(false, Ordering::SeqCst);
                // Never trap the cursor on a dead link.
                active_for_net.store(false, Ordering::SeqCst);
            }
            let mut st = status_for_net.lock().unwrap();
            st.connected = connected;
            st.encrypted = encrypted;
            st.peer_count = if connected { 1 } else { 0 };
            st.latency_us = latency_us;
            st.latency_ms = latency_us.map(|us| (us as f64) / 1000.0);
            st.peer_fingerprint = peer_fp;
            st.last_event = msg;
            let _ = app_for_net.emit("kvm://status", st.clone());
        });

    let app_for_portal = app.clone();
    let status_for_portal = Arc::clone(&state.status);
    let active_for_portal = Arc::clone(&active_remote);
    let cfg_clone = config.clone();
    let cb_clone = Arc::clone(&clipboard);
    let tx_clone = outbound_tx.clone();
    let run_clone = Arc::clone(&running);

    let session_for_net = session.clone();
    tauri::async_runtime::spawn(async move {
        let session = session_for_net;
        cb_clone.spawn_watcher(Arc::clone(&run_clone), cfg_clone.sync_clipboard, tx_clone);

        let net_run = session.clone();
        let net_cfg = cfg_clone.clone();
        let net_id = Arc::clone(&identity);
        tokio::spawn(async move {
            if net_cfg.role == DeviceRole::Controller {
                network::run_direct_lan_server(
                    net_cfg,
                    net_id,
                    net_run,
                    outbound_rx,
                    inbound_tx,
                    status_cb,
                )
                .await;
            } else {
                network::run_direct_lan_client(
                    net_cfg,
                    net_id,
                    net_run,
                    outbound_rx,
                    inbound_tx,
                    status_cb,
                )
                .await;
            }
        });

        while run_clone.load(Ordering::Relaxed) {
            // Drain everything queued and coalesce: applying a backlog of stale
            // mouse positions one by one is what makes the cursor feel laggy.
            let mut batch = Vec::with_capacity(64);
            match tokio::time::timeout(
                std::time::Duration::from_millis(500),
                inbound_rx.recv(),
            )
            .await
            {
                Ok(Some(msg)) => batch.push(msg),
                Ok(None) => break,
                Err(_) => continue, // re-check run_clone; stopped sessions exit
            }
            while let Ok(msg) = inbound_rx.try_recv() {
                batch.push(msg);
            }
            for msg in network::coalesce(batch) {
                match &msg {
                    WireMessage::ScreenSwitch { target } => {
                        // Peer crossed onto this computer (remote) or took its
                        // cursor back (local). Either way this side is not the
                        // one controlling right now; its own mouse can still
                        // grab control by crossing its edge (bidirectional).
                        let is_remote = target == "remote";
                        active_for_portal.store(false, Ordering::SeqCst);
                        {
                            let mut st = status_for_portal.lock().unwrap();
                            st.active_target =
                                if is_remote { "remote".into() } else { "local".into() };
                            st.last_event = if is_remote {
                                "موس و کیبورد سیستم دیگر روی این سیستم فعال شد".into()
                            } else {
                                "کنترل به سیستم دیگر برگشت".into()
                            };
                            let _ = app_for_portal.emit("kvm://status", st.clone());
                        }
                        let _ = app_for_portal.emit(
                            "kvm://portal",
                            serde_json::json!({
                                "kind": if is_remote { "in" } else { "peer-back" }
                            }),
                        );
                    }
                    WireMessage::LayoutSync { edge } => {
                        // Initiator chose where we sit relative to it; our
                        // crossing edge is the opposite. Applied live to the
                        // hook and reflected in the UI — no manual matching.
                        let my_edge = edge.opposite();
                        #[cfg(target_os = "windows")]
                        input_windows::set_edge(my_edge);
                        #[cfg(target_os = "macos")]
                        input_macos::set_edge(my_edge);
                        {
                            let mut st = status_for_portal.lock().unwrap();
                            st.last_event =
                                "جهت صفحه‌ها از سیستم شروع‌کننده تنظیم شد".into();
                            let _ = app_for_portal.emit("kvm://status", st.clone());
                        }
                        let _ = app_for_portal.emit(
                            "kvm://layout",
                            serde_json::json!({ "edge": my_edge.as_str() }),
                        );
                    }
                    WireMessage::ClipboardSynced { text } => {
                        if cfg_clone.sync_clipboard {
                            cb_clone.apply_remote(text);
                        }
                    }
                    _ => {
                        #[cfg(target_os = "windows")]
                        input_windows::apply_remote_input(
                            &msg,
                            screen_w,
                            screen_h,
                            cfg_clone.map_cmd_to_ctrl,
                        );
                        #[cfg(target_os = "macos")]
                        input_macos::apply_remote_input(
                            &msg,
                            screen_w,
                            screen_h,
                            cfg_clone.map_cmd_to_ctrl,
                        );
                    }
                }
            }
        }
    });

    state.status.lock().unwrap().clone()
}

pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_shell::init())
        .setup(|app| {
            let data_dir = app
                .path()
                .app_data_dir()
                .unwrap_or_else(|_| std::env::temp_dir().join("synclink-kvm"));
            let identity = Arc::new(DeviceIdentity::load_or_create(data_dir));
            let runtime = AppRuntime::new(Arc::clone(&identity));
            let peers = Arc::clone(&runtime.peers);
            let role = Arc::clone(&runtime.role);
            app.manage(runtime);

            // Automatic LAN discovery from the moment the app opens, so the
            // two computers see each other without typing any IP.
            let (screen_w, screen_h) = primary_screen_size();
            let _ = (screen_w, screen_h);
            let device_name = std::env::var("COMPUTERNAME")
                .or_else(|_| std::env::var("HOSTNAME"))
                .unwrap_or_else(|_| match current_os() {
                    OsType::Mac => "Mac".to_string(),
                    OsType::Windows => "Windows PC".to_string(),
                });
            let me = discovery::PeerInfo {
                id: identity.fingerprint.clone(),
                name: device_name,
                os: match current_os() {
                    OsType::Mac => "mac".to_string(),
                    OsType::Windows => "windows".to_string(),
                },
                role: "controller".to_string(),
                ip: network::detect_local_wifi_ip(),
                port: 8765,
                fingerprint: identity.fingerprint.clone(),
                last_seen: None,
            };
            let local_ip = network::detect_local_wifi_ip();
            let app_handle = app.handle().clone();
            let on_change: Arc<dyn Fn(Vec<discovery::PeerInfo>) + Send + Sync> =
                Arc::new(move |peers| {
                    let _ = app_handle.emit("kvm://peers", &peers);
                });
            tauri::async_runtime::spawn(discovery::run_discovery(
                me, local_ip, peers, on_change, role,
            ));

            if let Some(win) = app.get_webview_window("main") {
                let _ = win.set_title("KVMouse — ارتباط مستقیم و رمزگذاری‌شده");
                // Closing the window minimizes to tray; sharing keeps running.
                let win_clone = win.clone();
                win.on_window_event(move |event| {
                    if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                        api.prevent_close();
                        let _ = win_clone.hide();
                    }
                });
            }
            // Tray / menu-bar icon: show window or quit for real.
            {
                use tauri::menu::{Menu, MenuItem};
                use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
                let show = MenuItem::with_id(app, "show", "نمایش KVMouse", true, None::<&str>)?;
                let quit = MenuItem::with_id(app, "quit", "خروج", true, None::<&str>)?;
                let menu = Menu::with_items(app, &[&show, &quit])?;
                let mut tray = TrayIconBuilder::with_id("main-tray")
                    .tooltip("KVMouse · Codip")
                    .menu(&menu)
                    .show_menu_on_left_click(false)
                    .on_menu_event(|app, event| match event.id.as_ref() {
                        "show" => {
                            if let Some(win) = app.get_webview_window("main") {
                                let _ = win.show();
                                let _ = win.set_focus();
                            }
                        }
                        "quit" => app.exit(0),
                        _ => {}
                    })
                    .on_tray_icon_event(|tray, event| {
                        if let TrayIconEvent::Click {
                            button: MouseButton::Left,
                            button_state: MouseButtonState::Up,
                            ..
                        } = event
                        {
                            let app = tray.app_handle();
                            if let Some(win) = app.get_webview_window("main") {
                                if win.is_visible().unwrap_or(false) {
                                    let _ = win.hide();
                                } else {
                                    let _ = win.show();
                                    let _ = win.set_focus();
                                }
                            }
                        }
                    });
                if let Some(icon) = app.default_window_icon() {
                    tray = tray.icon(icon.clone());
                }
                let _ = tray.build(app)?;
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_system_info,
            reset_trusted_peer,
            open_accessibility_settings,
            open_input_monitoring_settings,
            request_permissions,
            get_permissions,
            hide_to_tray,
            get_kvm_status,
            get_peers,
            start_kvm,
            stop_kvm,
            updater::check_update,
            updater::install_update
        ])
        .run(tauri::generate_context!())
        .expect("error while running KVMouse");
}
