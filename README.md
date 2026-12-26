# SyncLink KVM — Offline Zero-Internet Encrypted Desktop App (Rust + Tauri v2)

Written in **Rust + Tauri v2** for **Windows ↔ Windows**, **macOS ↔ macOS**, and **Windows ↔ macOS**:
- **Zero Internet Usage**: Uses direct local Wi-Fi/LAN TCP (`TCP_NODELAY`), rejects all public internet IPs (RFC1918/link-local only), zero DNS queries, zero external servers.
- **Ultra-Low Latency**: Binary compact framing (9 bytes for mouse move) with no JSON/WebSocket overhead on the input hot path.
- **End-to-End Encrypted & Mutually Locked**:
  - Ephemeral **X25519** Diffie-Hellman key exchange (Perfect Forward Secrecy)
  - **Ed25519** device identity keys & automatic **two-device fingerprint pinning** (`trusted_peer.pub`)
  - **HKDF-SHA256** key derivation bound to Pairing PIN + optional Passphrase + both nonces
  - **HMAC-SHA256** mutual authentication + constant-time comparisons (`subtle`)
  - **ChaCha20-Poly1305** AEAD encryption on every mouse, keyboard, and clipboard packet
  - Strict monotonic **anti-replay sequence numbers** + **single-peer lock** + brute-force IP cooldown (3 failures -> 30s block)
  - **Zeroize** wipes session keys from RAM on disconnect

## Build Installers
- **Automatic (GitHub Actions)**: Push to GitHub -> Actions -> **Build SyncLink KVM Installers** -> download `.msi`/`.exe` (Windows) and Universal `.dmg` (Mac).
- **Local Windows**: Run `build_windows_installer.bat`
- **Local macOS**: Run `chmod +x build_mac_dmg.command && ./build_mac_dmg.command`
