use std::collections::HashMap;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc, Mutex,
};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use x25519_dalek::PublicKey;

use crate::protocol::{KvmConfig, WireMessage};
use crate::security::{
    compute_auth_tag, constant_time_eq, derive_session_keys, format_fingerprint,
    is_private_lan_ip, new_ephemeral_keypair, parse_lan_target, random_nonce_32,
    DeviceIdentity, EncryptedChannel, PROTOCOL_MAGIC,
};
use sha2::{Digest, Sha256};

const MAX_FRAME_LEN: usize = 65_536;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_FAILED_ATTEMPTS: u32 = 3;
const BAN_DURATION: Duration = Duration::from_secs(30);

pub type StatusCallback = Arc<dyn Fn(bool, bool, Option<u64>, Option<String>, String) + Send + Sync>;

/// Session generation token. Every start/stop bumps the shared counter, so
/// tasks from a previous session can never resurrect when a new session
/// starts — that resurrection (old server + old client fighting the new
/// ones over port 8765) was the connected/disconnected flapping.
#[derive(Clone)]
pub struct Session {
    generation: Arc<AtomicU64>,
    mine: u64,
}
impl Session {
    pub fn new(generation: Arc<AtomicU64>, mine: u64) -> Self { Self { generation, mine } }
    pub fn alive(&self) -> bool { self.generation.load(Ordering::SeqCst) == self.mine }
}

/// Detects local Wi-Fi/LAN IP purely from OS network interfaces — zero internet packets sent.
pub fn detect_local_wifi_ip() -> String {
    if let Ok(ip) = local_ip_address::local_ip() {
        if is_private_lan_ip(ip) {
            return ip.to_string();
        }
    }
    "127.0.0.1".to_string()
}

fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn now_micros() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_micros() as u64)
        .unwrap_or(0)
}

fn build_transcript(
    c_ed: &[u8; 32],
    c_x: &[u8; 32],
    c_n: &[u8; 32],
    s_ed: &[u8; 32],
    s_x: &[u8; 32],
    s_n: &[u8; 32],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(PROTOCOL_MAGIC);
    h.update(c_ed);
    h.update(c_x);
    h.update(c_n);
    h.update(s_ed);
    h.update(s_x);
    h.update(s_n);
    let digest = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

async fn send_raw_frame<W: AsyncWriteExt + Unpin>(writer: &mut W, data: &[u8]) -> Result<(), String> {
    if data.len() > MAX_FRAME_LEN {
        return Err("Frame exceeds maximum allowed size".to_string());
    }
    let len = (data.len() as u32).to_be_bytes();
    writer.write_all(&len).await.map_err(|e| e.to_string())?;
    writer.write_all(data).await.map_err(|e| e.to_string())?;
    writer.flush().await.map_err(|e| e.to_string())?;
    Ok(())
}

async fn recv_raw_frame<R: AsyncReadExt + Unpin>(reader: &mut R) -> Result<Vec<u8>, String> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).await.map_err(|e| e.to_string())?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_FRAME_LEN {
        return Err("Invalid frame length".to_string());
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await.map_err(|e| e.to_string())?;
    Ok(buf)
}

#[derive(Default)]
struct BruteForceGuard {
    failures: HashMap<String, (u32, Option<Instant>)>,
}

impl BruteForceGuard {
    fn is_banned(&mut self, ip: &str) -> bool {
        if let Some((count, until)) = self.failures.get(ip).copied() {
            if let Some(deadline) = until {
                if Instant::now() < deadline {
                    return true;
                }
                self.failures.remove(ip);
            } else if count >= MAX_FAILED_ATTEMPTS {
                self.failures.insert(ip.to_string(), (count, Some(Instant::now() + BAN_DURATION)));
                return true;
            }
        }
        false
    }

    fn record_failure(&mut self, ip: &str) {
        let entry = self.failures.entry(ip.to_string()).or_insert((0, None));
        entry.0 = entry.0.saturating_add(1);
        if entry.0 >= MAX_FAILED_ATTEMPTS {
            entry.1 = Some(Instant::now() + BAN_DURATION);
        }
    }

    fn clear(&mut self, ip: &str) {
        self.failures.remove(ip);
    }
}

/// Collapses a burst of queued messages for the wire: consecutive mouse moves
/// keep only the newest position (older ones are already stale — sending them
/// is exactly what makes the remote cursor trail behind), and consecutive
/// scrolls are summed. Order relative to clicks/keys is preserved: the latest
/// move before a click is still sent before that click.
pub fn coalesce(msgs: Vec<WireMessage>) -> Vec<WireMessage> {
    let mut out: Vec<WireMessage> = Vec::with_capacity(msgs.len());
    for msg in msgs {
        match msg {
            WireMessage::MouseMove { .. } => {
                if let Some(WireMessage::MouseMove { .. }) = out.last() {
                    *out.last_mut().unwrap() = msg;
                } else {
                    out.push(msg);
                }
            }
            WireMessage::MouseScroll { dx, dy } => {
                if let Some(WireMessage::MouseScroll { dx: pdx, dy: pdy }) = out.last_mut() {
                    *pdx = pdx.saturating_add(dx);
                    *pdy = pdy.saturating_add(dy);
                } else {
                    out.push(WireMessage::MouseScroll { dx, dy });
                }
            }
            other => out.push(other),
        }
    }
    out
}

async fn pump_encrypted_stream(
    stream: TcpStream,
    channel: EncryptedChannel,
    peer_fp: String,
    session: Session,
    outbound_rx: &mut mpsc::Receiver<WireMessage>,
    inbound_tx: &mpsc::UnboundedSender<WireMessage>,
    on_status: &StatusCallback,
) {
    let _ = stream.set_nodelay(true);
    let (mut reader, mut writer) = stream.into_split();
    let (mut tx_channel, mut rx_channel) = channel.split();

    on_status(
        true,
        true,
        None,
        Some(peer_fp.clone()),
        "اتصال رمزگذاری‌شده برقرار شد (ChaCha20-Poly1305)".to_string(),
    );

    // Dedicated reader task: a frame read is never cancelled mid-way (the old
    // select! loop could drop half-read frames when an outbound move won).
    // Last inbound frame time: if the peer dies without closing TCP (sleep,
    // Wi-Fi drop, crash), pings go unanswered and we must declare the link
    // dead instead of trapping the cursor on a ghost connection forever.
    let last_inbound_ms = Arc::new(AtomicU64::new(now_millis()));
    let last_inbound_reader = Arc::clone(&last_inbound_ms);
    let inbound_for_reader = inbound_tx.clone();
    let status_for_reader = Arc::clone(on_status);
    let peer_for_reader = peer_fp.clone();
    let (pong_tx, mut pong_rx) = mpsc::unbounded_channel::<WireMessage>();
    let reader_task = tokio::spawn(async move {
        loop {
            let sealed = match recv_raw_frame(&mut reader).await {
                Ok(f) => f,
                Err(_) => break,
            };
            last_inbound_reader.store(now_millis(), Ordering::Relaxed);
            let plain = match rx_channel.open(&sealed) {
                Ok(p) => p,
                Err(_) => {
                    status_for_reader(
                        false,
                        false,
                        None,
                        None,
                        "هشدار امنیتی: بسته دستکاری‌شده یا تکراری مسدود و ارتباط قطع شد".to_string(),
                    );
                    break;
                }
            };
            if let Some(msg) = WireMessage::decode_binary(&plain) {
                match msg {
                    WireMessage::PingRequest { client_time } => {
                        let _ = pong_tx.send(WireMessage::PingResponse { client_time });
                    }
                    WireMessage::PingResponse { client_time } => {
                        let rtt_us = now_micros().saturating_sub(client_time).max(1);
                        status_for_reader(
                            true,
                            true,
                            Some(rtt_us),
                            Some(peer_for_reader.clone()),
                            "متصل · رمزگذاری کامل".to_string(),
                        );
                    }
                    other => {
                        if inbound_for_reader.send(other).is_err() {
                            break;
                        }
                    }
                }
            }
        }
    });

    // Writer: drains everything already queued, coalesces stale mouse moves,
    // and writes the whole batch in one syscall — no per-move flush, no queue
    // of outdated positions for the cursor to replay.
    let mut ping_interval = tokio::time::interval(Duration::from_secs(2));
    ping_interval.tick().await; // skip the immediate first tick
    let mut batch: Vec<WireMessage> = Vec::with_capacity(64);
    let mut wire: Vec<u8> = Vec::with_capacity(4096);

    'writer: while session.alive() {
        batch.clear();
        tokio::select! {
            _ = ping_interval.tick() => {
                if now_millis().saturating_sub(last_inbound_ms.load(Ordering::Relaxed)) > 7_000 {
                    break 'writer; // peer silent >7s despite 2s pings: link is dead
                }
                batch.push(WireMessage::PingRequest { client_time: now_micros() });
            }
            maybe = outbound_rx.recv() => {
                match maybe {
                    Some(msg) => batch.push(msg),
                    None => break 'writer,
                }
            }
            maybe_pong = pong_rx.recv() => {
                match maybe_pong {
                    Some(msg) => batch.push(msg),
                    None => break 'writer, // reader died: connection is gone
                }
            }
        }
        while let Ok(msg) = outbound_rx.try_recv() {
            batch.push(msg);
        }
        while let Ok(msg) = pong_rx.try_recv() {
            batch.push(msg);
        }

        wire.clear();
        for msg in coalesce(std::mem::take(&mut batch)) {
            let bin = msg.encode_binary();
            match tx_channel.seal(&bin) {
                Ok(sealed) => {
                    wire.extend_from_slice(&(sealed.len() as u32).to_be_bytes());
                    wire.extend_from_slice(&sealed);
                }
                Err(_) => break 'writer,
            }
        }
        if writer.write_all(&wire).await.is_err() {
            break 'writer;
        }
    }
    reader_task.abort();
}

/// Runs the direct LAN-only Controller TCP server.
/// Strictly accepts at most 1 authenticated peer (single-peer lock), rejects public IPs,
/// enforces Ed25519 identity pinning, X25519 PFS, HMAC PIN proof, and ChaCha20-Poly1305 AEAD.
pub async fn run_direct_lan_server(
    config: KvmConfig,
    identity: Arc<DeviceIdentity>,
    session: Session,
    mut outbound_rx: mpsc::Receiver<WireMessage>,
    inbound_tx: mpsc::UnboundedSender<WireMessage>,
    on_status: StatusCallback,
) {
    let bind_addr = format!("0.0.0.0:{}", config.lan_port);
    let listener = match TcpListener::bind(&bind_addr).await {
        Ok(l) => l,
        Err(err) => {
            on_status(false, false, None, None, format!("خطا در باز کردن پورت {}: {err}", config.lan_port));
            return;
        }
    };

    let guard = Arc::new(Mutex::new(BruteForceGuard::default()));
    on_status(
        false,
        false,
        None,
        None,
        format!("در انتظار سیستم دوم روی پورت محلی {} (کاملاً آفلاین)", config.lan_port),
    );

    while session.alive() {
        let accept_res = tokio::time::timeout(Duration::from_millis(500), listener.accept()).await;
        let Ok(Ok((mut stream, addr))) = accept_res else {
            continue;
        };

        let peer_ip = addr.ip();
        if config.strict_lan_only && !is_private_lan_ip(peer_ip) {
            drop(stream);
            continue;
        }

        let ip_key = peer_ip.to_string();
        if guard.lock().unwrap().is_banned(&ip_key) {
            drop(stream);
            continue;
        }

        let _ = stream.set_nodelay(true);
        let handshake = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
            // 1. Receive ClientHello: MAGIC(8) || client_ed(32) || client_x(32) || client_nonce(32)
            let hello = recv_raw_frame(&mut stream).await?;
            if hello.len() != 8 + 32 + 32 + 32 || !constant_time_eq(&hello[0..8], PROTOCOL_MAGIC) {
                return Err("پروتکل نامعتبر".to_string());
            }

            let mut client_ed = [0u8; 32];
            let mut client_x = [0u8; 32];
            let mut client_nonce = [0u8; 32];
            client_ed.copy_from_slice(&hello[8..40]);
            client_x.copy_from_slice(&hello[40..72]);
            client_nonce.copy_from_slice(&hello[72..104]);

            // Enforce device lock if a peer was previously paired
            if config.lock_to_paired_device {
                if let Some(trusted) = identity.load_trusted_peer() {
                    if !constant_time_eq(&client_ed, &trusted) {
                        return Err("دستگاه ناشناس مسدود شد (قفل دوسیستمی فعال است)".to_string());
                    }
                }
            }

            // 2. Compute ephemeral X25519 DH + HKDF keys bound to PIN + passphrase
            let (server_eph_secret, server_x) = new_ephemeral_keypair();
            let server_nonce = random_nonce_32();
            let server_ed = identity.verifying_key.to_bytes();

            let shared = server_eph_secret.diffie_hellman(&PublicKey::from(client_x));
            let keys = derive_session_keys(
                *shared.as_bytes(),
                &config.pin,
                &config.passphrase,
                &client_nonce,
                &server_nonce,
                true,
            );

            let transcript = build_transcript(
                &client_ed,
                &client_x,
                &client_nonce,
                &server_ed,
                &server_x,
                &server_nonce,
            );
            let server_sig = identity.sign(&transcript);
            let server_mac = compute_auth_tag(&keys.auth_key, b"SRV", &transcript);

            // Send ServerHello: MAGIC(8) || s_ed(32) || s_x(32) || s_n(32) || s_sig(64) || s_mac(32)
            let mut resp = Vec::with_capacity(8 + 32 + 32 + 32 + 64 + 32);
            resp.extend_from_slice(PROTOCOL_MAGIC);
            resp.extend_from_slice(&server_ed);
            resp.extend_from_slice(&server_x);
            resp.extend_from_slice(&server_nonce);
            resp.extend_from_slice(&server_sig);
            resp.extend_from_slice(&server_mac);
            send_raw_frame(&mut stream, &resp).await?;

            // 3. Receive ClientAuth: client_sig(64) || client_mac(32)
            let auth = recv_raw_frame(&mut stream).await?;
            if auth.len() != 64 + 32 {
                return Err("پاسخ احراز هویت نامعتبر".to_string());
            }
            let mut client_sig = [0u8; 64];
            let mut client_mac = [0u8; 32];
            client_sig.copy_from_slice(&auth[0..64]);
            client_mac.copy_from_slice(&auth[64..96]);

            if !DeviceIdentity::verify_peer_signature(&client_ed, &transcript, &client_sig) {
                return Err("امضای دیجیتال دستگاه دوم معتبر نیست".to_string());
            }

            let expected_mac = compute_auth_tag(&keys.auth_key, b"CLI", &transcript);
            if !constant_time_eq(&client_mac, &expected_mac) {
                return Err("کد PIN یا گذرواژه امنیتی اشتباه است".to_string());
            }

            // Pin trusted device key on first successful pairing
            if identity.load_trusted_peer().is_none() && config.lock_to_paired_device {
                identity.save_trusted_peer(&client_ed);
            }

            Ok::<(EncryptedChannel, String), String>((
                EncryptedChannel::new(&keys),
                format_fingerprint(&client_ed),
            ))
        })
        .await;

        match handshake {
            Ok(Ok((channel, peer_fp))) => {
                guard.lock().unwrap().clear(&ip_key);
                // Drain stale outbound messages before streaming
                while outbound_rx.try_recv().is_ok() {}
                pump_encrypted_stream(
                    stream,
                    channel,
                    peer_fp,
                    session.clone(),
                    &mut outbound_rx,
                    &inbound_tx,
                    &on_status,
                )
                .await;
                if session.alive() {
                    on_status(false, false, None, None, "ارتباط قطع شد — منتظر اتصال مجدد...".to_string());
                }
            }
            Ok(Err(reason)) => {
                guard.lock().unwrap().record_failure(&ip_key);
                on_status(false, false, None, None, format!("اتصال مسدود شد: {reason}"));
            }
            Err(_) => {
                guard.lock().unwrap().record_failure(&ip_key);
            }
        }
    }
}

/// Runs the direct LAN-only Receiver TCP client.
/// Refuses non-private public IPs and verifies server signature + pinned fingerprint + PIN HMAC.
pub async fn run_direct_lan_client(
    config: KvmConfig,
    identity: Arc<DeviceIdentity>,
    session: Session,
    mut outbound_rx: mpsc::Receiver<WireMessage>,
    inbound_tx: mpsc::UnboundedSender<WireMessage>,
    on_status: StatusCallback,
) {
    let target = match parse_lan_target(&config.server_url, config.lan_port) {
        Ok(addr) => addr,
        Err(err) => {
            on_status(false, false, None, None, err);
            return;
        }
    };

    let mut connect_failures: u32 = 0;
    while session.alive() {
        on_status(false, false, None, None, format!("در حال اتصال مستقیم به {target} (بدون اینترنت)..."));
        let conn = tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(&target)).await;
        let Ok(Ok(mut stream)) = conn else {
            connect_failures += 1;
            if connect_failures >= 3 {
                on_status(false, false, None, None,
                    "سیستم دوم پاسخ نمی‌دهد؛ روی آن سیستم فایروال را برای KVMouse باز کن و شبکه را Private کن.".to_string());
            }
            // Backoff so a blocked port does not spin the status UI.
            let wait = (900u64 << connect_failures.min(3)).min(6000);
            tokio::time::sleep(Duration::from_millis(wait)).await;
            continue;
        };
        connect_failures = 0;

        let _ = stream.set_nodelay(true);
        let handshake = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
            let (client_eph_secret, client_x) = new_ephemeral_keypair();
            let client_nonce = random_nonce_32();
            let client_ed = identity.verifying_key.to_bytes();

            // 1. Send ClientHello
            let mut hello = Vec::with_capacity(8 + 32 + 32 + 32);
            hello.extend_from_slice(PROTOCOL_MAGIC);
            hello.extend_from_slice(&client_ed);
            hello.extend_from_slice(&client_x);
            hello.extend_from_slice(&client_nonce);
            send_raw_frame(&mut stream, &hello).await?;

            // 2. Receive ServerHello
            let resp = recv_raw_frame(&mut stream).await?;
            if resp.len() != 8 + 32 + 32 + 32 + 64 + 32 || !constant_time_eq(&resp[0..8], PROTOCOL_MAGIC) {
                return Err("پاسخ سرور نامعتبر است".to_string());
            }

            let mut server_ed = [0u8; 32];
            let mut server_x = [0u8; 32];
            let mut server_nonce = [0u8; 32];
            let mut server_sig = [0u8; 64];
            let mut server_mac = [0u8; 32];
            server_ed.copy_from_slice(&resp[8..40]);
            server_x.copy_from_slice(&resp[40..72]);
            server_nonce.copy_from_slice(&resp[72..104]);
            server_sig.copy_from_slice(&resp[104..168]);
            server_mac.copy_from_slice(&resp[168..200]);

            // Check pinned server fingerprint if locked
            if config.lock_to_paired_device {
                if let Some(trusted) = identity.load_trusted_peer() {
                    if !constant_time_eq(&server_ed, &trusted) {
                        return Err("هویت سرور با دستگاه جفت‌شده قبلی مطابقت ندارد!".to_string());
                    }
                }
            }

            let transcript = build_transcript(
                &client_ed,
                &client_x,
                &client_nonce,
                &server_ed,
                &server_x,
                &server_nonce,
            );
            if !DeviceIdentity::verify_peer_signature(&server_ed, &transcript, &server_sig) {
                return Err("امضای دیجیتال سرور نامعتبر است (احتمال حمله MITM)".to_string());
            }

            let shared = client_eph_secret.diffie_hellman(&PublicKey::from(server_x));
            let keys = derive_session_keys(
                *shared.as_bytes(),
                &config.pin,
                &config.passphrase,
                &client_nonce,
                &server_nonce,
                false,
            );

            let expected_srv_mac = compute_auth_tag(&keys.auth_key, b"SRV", &transcript);
            if !constant_time_eq(&server_mac, &expected_srv_mac) {
                return Err("کد PIN یا گذرواژه با سیستم اصلی مطابقت ندارد".to_string());
            }

            // 3. Send ClientAuth
            let client_sig = identity.sign(&transcript);
            let client_mac = compute_auth_tag(&keys.auth_key, b"CLI", &transcript);
            let mut auth = Vec::with_capacity(64 + 32);
            auth.extend_from_slice(&client_sig);
            auth.extend_from_slice(&client_mac);
            send_raw_frame(&mut stream, &auth).await?;

            if identity.load_trusted_peer().is_none() && config.lock_to_paired_device {
                identity.save_trusted_peer(&server_ed);
            }

            Ok::<(EncryptedChannel, String), String>((
                EncryptedChannel::new(&keys),
                format_fingerprint(&server_ed),
            ))
        })
        .await;

        match handshake {
            Ok(Ok((channel, peer_fp))) => {
                while outbound_rx.try_recv().is_ok() {}
                pump_encrypted_stream(
                    stream,
                    channel,
                    peer_fp,
                    session.clone(),
                    &mut outbound_rx,
                    &inbound_tx,
                    &on_status,
                )
                .await;
                if session.alive() {
                    on_status(false, false, None, None, "ارتباط قطع شد، تلاش مجدد...".to_string());
                }
            }
            Ok(Err(reason)) => {
                on_status(false, false, None, None, format!("خطای امنیتی: {reason}"));
                tokio::time::sleep(Duration::from_secs(4)).await;
            }
            Err(_) => {
                on_status(false, false, None, None, "زمان Handshake به پایان رسید".to_string());
            }
        }
        tokio::time::sleep(Duration::from_millis(800)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coalesce_keeps_only_latest_move() {
        let msgs = vec![
            WireMessage::MouseMove { x: 0.1, y: 0.1 },
            WireMessage::MouseMove { x: 0.2, y: 0.2 },
            WireMessage::MouseMove { x: 0.3, y: 0.3 },
        ];
        let out = coalesce(msgs);
        assert_eq!(out.len(), 1);
        assert!(matches!(out[0], WireMessage::MouseMove { x, .. } if (x - 0.3).abs() < 1e-9));
    }

    #[test]
    fn coalesce_preserves_move_before_click() {
        let msgs = vec![
            WireMessage::MouseMove { x: 0.1, y: 0.1 },
            WireMessage::MouseMove { x: 0.9, y: 0.9 },
            WireMessage::MouseClick {
                button: "left".into(),
                action: "down".into(),
                x: 0.9,
                y: 0.9,
            },
            WireMessage::MouseMove { x: 0.5, y: 0.5 },
        ];
        let out = coalesce(msgs);
        assert_eq!(out.len(), 3);
        assert!(matches!(out[0], WireMessage::MouseMove { x, .. } if (x - 0.9).abs() < 1e-9));
        assert!(matches!(out[1], WireMessage::MouseClick { .. }));
    }

    fn test_config(role: crate::protocol::DeviceRole, port: u16, url: String) -> KvmConfig {
        KvmConfig { pin: "123456".into(), passphrase: String::new(), strict_lan_only: false,
            lock_to_paired_device: false, role, local_os: crate::protocol::OsType::Windows,
            remote_os: crate::protocol::OsType::Mac, secondary_edge: crate::protocol::EdgeSide::Right,
            map_cmd_to_ctrl: true, sync_clipboard: false, sensitivity: 1.0, lan_port: port,
            server_url: url, use_local_lan: true }
    }

    /// Simulated two computers on loopback: handshake, encrypted message in
    /// BOTH directions, then a restart (generation bump) must kill the old
    /// session instead of flapping against the new one.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn two_node_handshake_bidirectional_and_restart() {
        use crate::protocol::DeviceRole;
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);
        let dir = std::env::temp_dir().join(format!("kvmouse-test-{}", std::process::id()));
        let id_a = Arc::new(DeviceIdentity::load_or_create(dir.join("a")));
        let id_b = Arc::new(DeviceIdentity::load_or_create(dir.join("b")));
        let generation = Arc::new(AtomicU64::new(1));
        let session = Session::new(Arc::clone(&generation), 1);
        let (a_out_tx, a_out_rx) = mpsc::channel(64);
        let (a_in_tx, mut a_in_rx) = mpsc::unbounded_channel();
        let (b_out_tx, b_out_rx) = mpsc::channel(64);
        let (b_in_tx, mut b_in_rx) = mpsc::unbounded_channel();
        let connected_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let cc = Arc::clone(&connected_count);
        let status: StatusCallback = Arc::new(move |connected, _, _, _, _| {
            if connected { cc.fetch_add(1, Ordering::SeqCst); }
        });
        let server = tokio::spawn(run_direct_lan_server(
            test_config(DeviceRole::Controller, port, String::new()),
            id_a, session.clone(), a_out_rx, a_in_tx, Arc::clone(&status)));
        let client = tokio::spawn(run_direct_lan_client(
            test_config(DeviceRole::Receiver, port, format!("127.0.0.1:{port}")),
            id_b, session.clone(), b_out_rx, b_in_tx, status));
        // Wait for both sides to finish the handshake (queued pre-connect
        // messages are drained by design, like stale mouse moves).
        for _ in 0..200 {
            if connected_count.load(Ordering::SeqCst) >= 2 { break; }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(connected_count.load(Ordering::SeqCst) >= 2, "both sides connected");
        // B -> A
        b_out_tx.try_send(WireMessage::MouseMove { x: 0.25, y: 0.75 }).unwrap();
        let got = tokio::time::timeout(Duration::from_secs(10), a_in_rx.recv()).await
            .expect("A receives").expect("channel open");
        assert!(matches!(got, WireMessage::MouseMove { x, .. } if (x - 0.25).abs() < 0.01));
        // A -> B
        a_out_tx.try_send(WireMessage::KeyEvent { key: "a".into(), action: "down".into(), source_os: "windows".into() }).unwrap();
        let got = tokio::time::timeout(Duration::from_secs(10), b_in_rx.recv()).await
            .expect("B receives").expect("channel open");
        assert!(matches!(got, WireMessage::KeyEvent { ref key, .. } if key == "a"));
        // Restart: bump generation; old tasks must exit, not flap.
        generation.store(2, Ordering::SeqCst);
        tokio::time::timeout(Duration::from_secs(10), server).await.expect("server exits").unwrap();
        tokio::time::timeout(Duration::from_secs(10), client).await.expect("client exits").unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn coalesce_sums_scrolls() {
        let msgs = vec![
            WireMessage::MouseScroll { dx: 0, dy: 1 },
            WireMessage::MouseScroll { dx: 0, dy: 2 },
            WireMessage::MouseScroll { dx: 1, dy: -1 },
        ];
        let out = coalesce(msgs);
        assert_eq!(out.len(), 1);
        assert!(matches!(out[0], WireMessage::MouseScroll { dx: 1, dy: 2 }));
    }
}
