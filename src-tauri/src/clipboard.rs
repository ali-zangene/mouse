use arboard::Clipboard;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

use crate::protocol::WireMessage;

pub struct ClipboardBridge {
    last_text: Arc<Mutex<String>>,
    ignore_until: Arc<Mutex<Instant>>,
}

impl ClipboardBridge {
    pub fn new() -> Self {
        Self {
            last_text: Arc::new(Mutex::new(String::new())),
            ignore_until: Arc::new(Mutex::new(Instant::now())),
        }
    }

    pub fn apply_remote(&self, text: &str) {
        if text.is_empty() {
            return;
        }
        {
            let mut last = self.last_text.lock().unwrap();
            if *last == text {
                return;
            }
            *last = text.to_string();
        }
        {
            let mut until = self.ignore_until.lock().unwrap();
            *until = Instant::now() + Duration::from_millis(1200);
        }
        if let Ok(mut cb) = Clipboard::new() {
            let _ = cb.set_text(text.to_string());
        }
    }

    pub fn spawn_watcher(
        &self,
        running: Arc<AtomicBool>,
        enabled: bool,
        outbound_tx: mpsc::UnboundedSender<WireMessage>,
    ) {
        if !enabled {
            return;
        }
        let last_text = Arc::clone(&self.last_text);
        let ignore_until = Arc::clone(&self.ignore_until);

        tokio::spawn(async move {
            while running.load(Ordering::Relaxed) {
                tokio::time::sleep(Duration::from_millis(650)).await;
                let now = Instant::now();
                if now < *ignore_until.lock().unwrap() {
                    continue;
                }
                let current = tokio::task::spawn_blocking(|| {
                    Clipboard::new().ok().and_then(|mut cb| cb.get_text().ok())
                })
                .await
                .ok()
                .flatten();

                if let Some(text) = current {
                    if !text.is_empty() {
                        let mut last = last_text.lock().unwrap();
                        if *last != text {
                            *last = text.clone();
                            let _ = outbound_tx.send(WireMessage::ClipboardPush { text });
                        }
                    }
                }
            }
        });
    }
}
