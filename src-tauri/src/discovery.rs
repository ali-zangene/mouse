//! Automatic LAN discovery for KVMouse.
//!
//! Every running instance broadcasts a tiny UDP announcement once a second
//! and listens for the same from other instances, so the two computers find
//! each other with zero typing. This is the piece that was missing: before,
//! both sides defaulted to "controller" (listen-only) and the receiver had
//! to hand-type the controller's IP, so two fresh installs never met.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;

pub const DISCOVERY_PORT: u16 = 8766;
const MAGIC: &str = "KVMOUSE1";
const ANNOUNCE_EVERY: Duration = Duration::from_secs(1);
const PEER_TTL: Duration = Duration::from_secs(12); // tolerate dropped broadcasts; 4s made peers flap in/out

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct PeerInfo {
    pub id: String,
    pub name: String,
    pub os: String,
    pub role: String,
    pub ip: String,
    pub port: u16,
    pub fingerprint: String,
    #[serde(skip)]
    pub last_seen: Option<Instant>,
}

/// Wire format: KVMOUSE1|id|name|os|role|tcp_port|fingerprint
/// Fields are sanitized so '|' can never appear inside one.
pub fn encode_announcement(p: &PeerInfo) -> Vec<u8> {
    let clean = |s: &str| s.replace('|', " ").chars().take(64).collect::<String>();
    format!(
        "{}|{}|{}|{}|{}|{}|{}",
        MAGIC,
        clean(&p.id),
        clean(&p.name),
        clean(&p.os),
        clean(&p.role),
        p.port,
        clean(&p.fingerprint)
    )
    .into_bytes()
}

pub fn decode_announcement(data: &[u8], from: SocketAddr) -> Option<PeerInfo> {
    let text = std::str::from_utf8(data).ok()?;
    let mut parts = text.trim().split('|');
    if parts.next()? != MAGIC {
        return None;
    }
    let id = parts.next()?.to_string();
    let name = parts.next()?.to_string();
    let os = parts.next()?.to_string();
    let role = parts.next()?.to_string();
    let port: u16 = parts.next()?.parse().ok()?;
    let fingerprint = parts.next().unwrap_or("").to_string();
    if id.is_empty() || name.is_empty() || port == 0 {
        return None;
    }
    Some(PeerInfo {
        id,
        name,
        os,
        role,
        ip: from.ip().to_string(),
        port,
        fingerprint,
        last_seen: Some(Instant::now()),
    })
}

fn broadcast_targets(local_ip: &str) -> Vec<SocketAddr> {
    let mut targets = vec![SocketAddr::from((Ipv4Addr::BROADCAST, DISCOVERY_PORT))];
    // Directed subnet broadcast (x.x.x.255) — some routers/APs drop the
    // limited broadcast but pass the directed one, and vice versa.
    if let Ok(ip) = local_ip.parse::<Ipv4Addr>() {
        let o = ip.octets();
        if o[0] != 127 {
            targets.push(SocketAddr::from((
                Ipv4Addr::new(o[0], o[1], o[2], 255),
                DISCOVERY_PORT,
            )));
        }
    }
    targets
}

pub type PeerMap = Arc<Mutex<HashMap<String, PeerInfo>>>;

/// Runs forever (until the app exits): announce ourselves, collect peers,
/// expire stale ones, and call `on_change` with the fresh list whenever it
/// changes so the UI can re-render.
pub async fn run_discovery(
    me: PeerInfo,
    local_ip: String,
    peers: PeerMap,
    on_change: Arc<dyn Fn(Vec<PeerInfo>) + Send + Sync>,
    role: Arc<Mutex<String>>,
) {
    let socket = match UdpSocket::bind(("0.0.0.0", DISCOVERY_PORT)).await {
        Ok(s) => s,
        Err(_) => {
            // Port busy (second instance?): still try an ephemeral socket so
            // we can at least announce; listening may be limited.
            match UdpSocket::bind(("0.0.0.0", 0)).await {
                Ok(s) => s,
                Err(_) => return,
            }
        }
    };
    let _ = socket.set_broadcast(true);
    let socket = Arc::new(socket);

    // Announcer
    {
        let socket = Arc::clone(&socket);
        let me = me.clone();
        let targets = broadcast_targets(&local_ip);
        tokio::spawn(async move {
            loop {
                let mut me_now = me.clone();
                me_now.role = role.lock().unwrap().clone();
                let packet = encode_announcement(&me_now);
                for t in &targets {
                    let _ = socket.send_to(&packet, t).await;
                }
                tokio::time::sleep(ANNOUNCE_EVERY).await;
            }
        });
    }

    // Listener + expiry
    let mut buf = [0u8; 512];
    let mut last_snapshot: Vec<String> = Vec::new();
    loop {
        match tokio::time::timeout(Duration::from_millis(700), socket.recv_from(&mut buf)).await {
            Ok(Ok((len, from))) => {
                if let Some(peer) = decode_announcement(&buf[..len], from) {
                    if peer.id != me.id {
                        peers.lock().unwrap().insert(peer.id.clone(), peer);
                    }
                }
            }
            _ => {}
        }
        // Expire + publish on change
        let snapshot: Vec<PeerInfo> = {
            let mut map = peers.lock().unwrap();
            map.retain(|_, p| {
                p.last_seen
                    .map(|t| t.elapsed() < PEER_TTL)
                    .unwrap_or(false)
            });
            let mut v: Vec<PeerInfo> = map.values().cloned().collect();
            v.sort_by(|a, b| a.name.cmp(&b.name));
            v
        };
        let keys: Vec<String> = snapshot
            .iter()
            .map(|p| format!("{}@{}:{}:{}", p.id, p.ip, p.port, p.role))
            .collect();
        if keys != last_snapshot {
            last_snapshot = keys;
            on_change(snapshot);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> PeerInfo {
        PeerInfo {
            id: "abc123".into(),
            name: "Ali-PC".into(),
            os: "windows".into(),
            role: "controller".into(),
            ip: String::new(),
            port: 8765,
            fingerprint: "AA:BB".into(),
            last_seen: None,
        }
    }

    #[test]
    fn announcement_roundtrip() {
        let packet = encode_announcement(&sample());
        let from: SocketAddr = "192.168.1.42:8766".parse().unwrap();
        let peer = decode_announcement(&packet, from).unwrap();
        assert_eq!(peer.id, "abc123");
        assert_eq!(peer.name, "Ali-PC");
        assert_eq!(peer.ip, "192.168.1.42");
        assert_eq!(peer.port, 8765);
        assert_eq!(peer.role, "controller");
    }

    #[test]
    fn garbage_and_foreign_packets_rejected() {
        let from: SocketAddr = "192.168.1.42:8766".parse().unwrap();
        assert!(decode_announcement(b"hello", from).is_none());
        assert!(decode_announcement(b"KVMOUSE1|only|three", from).is_none());
        assert!(decode_announcement(b"KVMOUSE1|id|name|mac|receiver|0|fp", from).is_none());
        assert!(decode_announcement(&[0xff, 0xfe], from).is_none());
    }

    #[test]
    fn pipes_in_name_cannot_break_format() {
        let mut p = sample();
        p.name = "Evil|Name|Here".into();
        let packet = encode_announcement(&p);
        let from: SocketAddr = "10.0.0.5:8766".parse().unwrap();
        let peer = decode_announcement(&packet, from).unwrap();
        assert_eq!(peer.port, 8765);
    }
}
