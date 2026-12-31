use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Nonce,
};
use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use subtle::ConstantTimeEq;
use x25519_dalek::{EphemeralSecret, PublicKey};
use zeroize::Zeroize;

type HmacSha256 = Hmac<Sha256>;

pub const PROTOCOL_MAGIC: &[u8; 8] = b"SLKVM2\x00\x01";

/// Strictly validates that an IP address belongs to the local Wi-Fi / LAN network.
/// Prevents any traffic from ever routing over the public internet.
pub fn is_private_lan_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private() || v4.is_loopback() || v4.is_link_local()
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || (v6.segments()[0] & 0xfe00) == 0xfc00 // fc00::/7 Unique Local
                || (v6.segments()[0] & 0xffc0) == 0xfe80 // fe80::/10 Link-Local
        }
    }
}

pub fn parse_lan_target(input: &str, default_port: u16) -> Result<String, String> {
    let clean = input.trim().trim_start_matches("tcp://").trim_start_matches("ws://").trim_start_matches("wss://");
    let host_port = clean.split('/').next().unwrap_or(clean);
    let (host, port) = if let Some((h, p)) = host_port.rsplit_once(':') {
        let parsed_port = p.parse::<u16>().unwrap_or(default_port);
        (h.trim_matches(|c| c == '[' || c == ']'), parsed_port)
    } else {
        (host_port, default_port)
    };
    let ip: IpAddr = host
        .parse::<Ipv4Addr>()
        .map(IpAddr::V4)
        .or_else(|_| host.parse::<IpAddr>())
        .map_err(|_| "فقط آدرس IP مستقیم شبکه محلی مجاز است (بدون نیاز به DNS و اینترنت)".to_string())?;

    if !is_private_lan_ip(ip) {
        return Err("آدرس عمومی اینترنت مسدود شد. فقط شبکه محلی وای‌فای (LAN) مجاز است.".to_string());
    }
    Ok(format!("{ip}:{port}"))
}

pub fn format_fingerprint(pubkey: &[u8; 32]) -> String {
    let digest = Sha256::digest(pubkey);
    let hex_str = hex::encode_upper(&digest[..12]);
    hex_str
        .as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).unwrap_or(""))
        .collect::<Vec<_>>()
        .join("-")
}

pub struct DeviceIdentity {
    signing_key: SigningKey,
    pub verifying_key: VerifyingKey,
    pub fingerprint: String,
    storage_dir: PathBuf,
}

impl DeviceIdentity {
    pub fn load_or_create(storage_dir: PathBuf) -> Self {
        let _ = fs::create_dir_all(&storage_dir);
        let key_path = storage_dir.join("device_ed25519.key");

        let signing_key = if let Ok(bytes) = fs::read(&key_path) {
            if bytes.len() == 32 {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&bytes);
                let sk = SigningKey::from_bytes(&arr);
                arr.zeroize();
                sk
            } else {
                Self::generate_and_save(&key_path)
            }
        } else {
            Self::generate_and_save(&key_path)
        };

        let verifying_key = signing_key.verifying_key();
        let fingerprint = format_fingerprint(verifying_key.as_bytes());
        Self {
            signing_key,
            verifying_key,
            fingerprint,
            storage_dir,
        }
    }

    fn generate_and_save(key_path: &PathBuf) -> SigningKey {
        let mut seed = [0u8; 32];
        OsRng.fill_bytes(&mut seed);
        let sk = SigningKey::from_bytes(&seed);
        let _ = fs::write(key_path, seed);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(key_path, fs::Permissions::from_mode(0o600));
        }
        seed.zeroize();
        sk
    }

    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.signing_key.sign(message).to_bytes()
    }

    pub fn verify_peer_signature(pubkey: &[u8; 32], message: &[u8], sig_bytes: &[u8; 64]) -> bool {
        let Ok(vk) = VerifyingKey::from_bytes(pubkey) else {
            return false;
        };
        let sig = ed25519_dalek::Signature::from_bytes(sig_bytes);
        vk.verify(message, &sig).is_ok()
    }

    pub fn load_trusted_peer(&self) -> Option<[u8; 32]> {
        let path = self.storage_dir.join("trusted_peer.pub");
        let bytes = fs::read(path).ok()?;
        if bytes.len() != 32 {
            return None;
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        Some(arr)
    }

    pub fn save_trusted_peer(&self, pubkey: &[u8; 32]) {
        let path = self.storage_dir.join("trusted_peer.pub");
        let _ = fs::write(&path, pubkey);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
        }
    }

    pub fn clear_trusted_peer(&self) {
        let _ = fs::remove_file(self.storage_dir.join("trusted_peer.pub"));
    }

    pub fn trusted_fingerprint(&self) -> Option<String> {
        self.load_trusted_peer().map(|k| format_fingerprint(&k))
    }
}

pub fn new_ephemeral_keypair() -> (EphemeralSecret, [u8; 32]) {
    let secret = EphemeralSecret::random_from_rng(OsRng);
    let pubkey = PublicKey::from(&secret).to_bytes();
    (secret, pubkey)
}

pub fn random_nonce_32() -> [u8; 32] {
    let mut n = [0u8; 32];
    OsRng.fill_bytes(&mut n);
    n
}

pub struct DerivedKeys {
    pub tx_key: [u8; 32],
    pub rx_key: [u8; 32],
    pub auth_key: [u8; 32],
}

impl Drop for DerivedKeys {
    fn drop(&mut self) {
        self.tx_key.zeroize();
        self.rx_key.zeroize();
        self.auth_key.zeroize();
    }
}

/// Derives directional ChaCha20-Poly1305 AEAD keys + mutual HMAC auth key
/// bound to: Ephemeral X25519 DH + PIN + Passphrase + Both Nonces.
pub fn derive_session_keys(
    shared_dh: [u8; 32],
    pin: &str,
    passphrase: &str,
    client_nonce: &[u8; 32],
    server_nonce: &[u8; 32],
    is_server: bool,
) -> DerivedKeys {
    let mut salt_hasher = Sha256::new();
    salt_hasher.update(PROTOCOL_MAGIC);
    salt_hasher.update(client_nonce);
    salt_hasher.update(server_nonce);
    salt_hasher.update(pin.trim().as_bytes());
    salt_hasher.update(b"::");
    salt_hasher.update(passphrase.as_bytes());
    let salt = salt_hasher.finalize();

    let hk = Hkdf::<Sha256>::new(Some(&salt), &shared_dh);
    let mut c2s = [0u8; 32];
    let mut s2c = [0u8; 32];
    let mut auth_key = [0u8; 32];

    hk.expand(b"synclink-c2s-chacha20poly1305", &mut c2s).expect("hkdf len");
    hk.expand(b"synclink-s2c-chacha20poly1305", &mut s2c).expect("hkdf len");
    hk.expand(b"synclink-mutual-auth-hmac", &mut auth_key).expect("hkdf len");

    if is_server {
        DerivedKeys {
            tx_key: s2c,
            rx_key: c2s,
            auth_key,
        }
    } else {
        DerivedKeys {
            tx_key: c2s,
            rx_key: s2c,
            auth_key,
        }
    }
}

pub fn compute_auth_tag(auth_key: &[u8; 32], label: &[u8], transcript: &[u8]) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(auth_key).expect("hmac key");
    mac.update(label);
    mac.update(transcript);
    let out = mac.finalize().into_bytes();
    let mut tag = [0u8; 32];
    tag.copy_from_slice(&out);
    tag
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}

fn make_nonce(seq: u64) -> Nonce {
    let mut n = [0u8; 12];
    n[4..12].copy_from_slice(&seq.to_be_bytes());
    *Nonce::from_slice(&n)
}

/// Sending half. Split from the receiving half so the network layer can run a
/// dedicated reader task and a dedicated writer task concurrently — the old
/// single `select!` loop could cancel a half-read frame whenever an outbound
/// mouse move won the race, corrupting the stream and adding lag.
pub struct TxChannel {
    cipher: ChaCha20Poly1305,
    seq: u64,
}

impl TxChannel {
    /// Encrypts plaintext with ChaCha20-Poly1305 and strictly monotonic sequence AAD.
    /// Frame layout: [seq: u64 BE][ciphertext + 16-byte Poly1305 tag]
    pub fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, String> {
        let seq = self.seq;
        self.seq = self
            .seq
            .checked_add(1)
            .ok_or_else(|| "Session sequence exhausted, reconnect required".to_string())?;
        let nonce = make_nonce(seq);
        let aad = seq.to_be_bytes();
        let ct = self
            .cipher
            .encrypt(&nonce, Payload { msg: plaintext, aad: &aad })
            .map_err(|_| "Encryption failure".to_string())?;

        let mut frame = Vec::with_capacity(8 + ct.len());
        frame.extend_from_slice(&aad);
        frame.extend_from_slice(&ct);
        Ok(frame)
    }
}

/// Receiving half; see `TxChannel`.
pub struct RxChannel {
    cipher: ChaCha20Poly1305,
    seq: u64,
}

impl RxChannel {
    /// Verifies Poly1305 integrity tag and strict monotonic sequence counter (anti-replay).
    pub fn open(&mut self, frame: &[u8]) -> Result<Vec<u8>, String> {
        if frame.len() < 8 + 16 {
            return Err("Invalid encrypted frame size".to_string());
        }
        let mut seq_bytes = [0u8; 8];
        seq_bytes.copy_from_slice(&frame[0..8]);
        let seq = u64::from_be_bytes(seq_bytes);
        if seq <= self.seq {
            return Err("Replay attack detected — packet dropped".to_string());
        }
        let nonce = make_nonce(seq);
        let pt = self
            .cipher
            .decrypt(&nonce, Payload { msg: &frame[8..], aad: &seq_bytes })
            .map_err(|_| "Authentication tag verification failed".to_string())?;
        self.seq = seq;
        Ok(pt)
    }
}

pub struct EncryptedChannel {
    tx: TxChannel,
    rx: RxChannel,
}

impl EncryptedChannel {
    pub fn new(keys: &DerivedKeys) -> Self {
        Self {
            tx: TxChannel {
                cipher: ChaCha20Poly1305::new((&keys.tx_key).into()),
                seq: 1,
            },
            rx: RxChannel {
                cipher: ChaCha20Poly1305::new((&keys.rx_key).into()),
                seq: 0,
            },
        }
    }

    pub fn split(self) -> (TxChannel, RxChannel) {
        (self.tx, self.rx)
    }
}
