#!/bin/bash
cd "$(dirname "$0")"
echo "=================================================="
echo " SyncLink KVM — Rust macOS Installer (.dmg/.app)"
echo "=================================================="

if ! command -v cargo &> /dev/null; then
  echo "[ERROR] Rust is not installed. Run: curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh"
  exit 1
fi

if ! cargo tauri --version &> /dev/null; then
  echo "Installing Tauri v2 CLI..."
  cargo install tauri-cli --version "^2.0.0"
fi

echo "Generating macOS icons and building Universal .dmg installer..."
cargo tauri icon src-tauri/icons/icon.png
rustup target add aarch64-apple-darwin x86_64-apple-darwin
cargo tauri build --target universal-apple-darwin
echo ""
echo "Installer created inside: src-tauri/target/universal-apple-darwin/release/bundle/dmg/"
