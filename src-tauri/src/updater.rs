//! Built-in self-updater: checks GitHub Releases for ali-zangene/mouse,
//! downloads the installer for this OS and applies it, so the user never
//! has to uninstall/reinstall manually. No signing secret is required
//! (unlike the Tauri updater plugin), which keeps the existing GitHub
//! Actions release flow working as-is.

use serde::Serialize;
use std::io::Read;
use std::path::PathBuf;
use tauri::{AppHandle, Emitter};

pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");
const LATEST_RELEASE_API: &str =
    "https://api.github.com/repos/ali-zangene/mouse/releases/latest";

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateInfo {
    pub current_version: String,
    pub latest_version: String,
    pub update_available: bool,
    pub asset_name: Option<String>,
    pub download_url: Option<String>,
    pub release_url: String,
    pub notes: String,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateProgress {
    pub phase: String, // checking | downloading | installing | done | error | uptodate
    pub percent: Option<u32>,
    pub message: String,
}

fn emit(app: &AppHandle, phase: &str, percent: Option<u32>, message: &str) {
    let _ = app.emit(
        "kvm://update",
        UpdateProgress {
            phase: phase.to_string(),
            percent,
            message: message.to_string(),
        },
    );
}

/// Parse "v1.2.3" / "1.2.3" into comparable tuple.
pub fn parse_version(v: &str) -> (u64, u64, u64) {
    let v = v.trim().trim_start_matches('v');
    let mut parts = v.split(|c: char| !c.is_ascii_digit());
    let mut next = || {
        parts
            .by_ref()
            .find(|p| !p.is_empty())
            .and_then(|p| p.parse::<u64>().ok())
            .unwrap_or(0)
    };
    (next(), next(), next())
}

pub fn is_newer(latest: &str, current: &str) -> bool {
    parse_version(latest) > parse_version(current)
}

/// Pick the right release asset for this OS.
/// Windows: NSIS *-setup.exe (silent /S, current-user install).
/// macOS: *.app.tar.gz (replace .app bundle), falling back to *.dmg.
pub fn pick_asset<'a>(names: &[&'a str], os: &str) -> Option<&'a str> {
    let lower = |n: &&str| n.to_lowercase();
    if os == "windows" {
        names
            .iter()
            .find(|n| lower(n).ends_with("-setup.exe"))
            .or_else(|| names.iter().find(|n| lower(n).ends_with(".exe")))
            .or_else(|| names.iter().find(|n| lower(n).ends_with(".msi")))
            .copied()
    } else {
        names
            .iter()
            .find(|n| lower(n).ends_with(".app.tar.gz"))
            .or_else(|| names.iter().find(|n| lower(n).ends_with(".dmg")))
            .copied()
    }
}

fn current_os() -> &'static str {
    if cfg!(target_os = "macos") {
        "mac"
    } else {
        "windows"
    }
}

fn fetch_latest() -> Result<UpdateInfo, String> {
    let resp = ureq::get(LATEST_RELEASE_API)
        .set("User-Agent", "KVMouse-Updater")
        .set("Accept", "application/vnd.github+json")
        .timeout(std::time::Duration::from_secs(20))
        .call()
        .map_err(|e| format!("اتصال به گیت‌هاب ناموفق بود: {e}"))?;
    let json: serde_json::Value = resp
        .into_json()
        .map_err(|e| format!("پاسخ گیت‌هاب خوانا نبود: {e}"))?;
    let tag = json["tag_name"].as_str().unwrap_or("").to_string();
    let latest = tag.trim_start_matches('v').to_string();
    let assets = json["assets"].as_array().cloned().unwrap_or_default();
    let names: Vec<&str> = assets
        .iter()
        .filter_map(|a| a["name"].as_str())
        .collect();
    let picked = pick_asset(&names, current_os());
    let download_url = picked.and_then(|name| {
        assets
            .iter()
            .find(|a| a["name"].as_str() == Some(name))
            .and_then(|a| a["browser_download_url"].as_str())
            .map(|s| s.to_string())
    });
    Ok(UpdateInfo {
        current_version: CURRENT_VERSION.to_string(),
        update_available: is_newer(&latest, CURRENT_VERSION) && download_url.is_some(),
        latest_version: latest,
        asset_name: picked.map(|s| s.to_string()),
        download_url,
        release_url: json["html_url"].as_str().unwrap_or("").to_string(),
        notes: json["body"].as_str().unwrap_or("").to_string(),
    })
}

#[tauri::command]
pub async fn check_update(app: AppHandle) -> Result<UpdateInfo, String> {
    emit(&app, "checking", None, "در حال بررسی نسخه جدید…");
    let info = tauri::async_runtime::spawn_blocking(fetch_latest)
        .await
        .map_err(|e| e.to_string())??;
    if info.update_available {
        emit(
            &app,
            "available",
            None,
            &format!("نسخه {} آماده است", info.latest_version),
        );
    } else {
        emit(&app, "uptodate", None, "آخرین نسخه را داری ✓");
    }
    Ok(info)
}

fn download(app: &AppHandle, url: &str, file_name: &str) -> Result<PathBuf, String> {
    let resp = ureq::get(url)
        .set("User-Agent", "KVMouse-Updater")
        .timeout(std::time::Duration::from_secs(600))
        .call()
        .map_err(|e| format!("دانلود ناموفق بود: {e}"))?;
    let total: u64 = resp
        .header("Content-Length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let dest = std::env::temp_dir().join(file_name);
    let mut reader = resp.into_reader();
    let mut file = std::fs::File::create(&dest).map_err(|e| e.to_string())?;
    let mut buf = [0u8; 64 * 1024];
    let mut done: u64 = 0;
    loop {
        let n = reader.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        use std::io::Write;
        file.write_all(&buf[..n]).map_err(|e| e.to_string())?;
        done += n as u64;
        if total > 0 {
            let pct = ((done * 100) / total) as u32;
            emit(app, "downloading", Some(pct), "در حال دانلود به‌روزرسانی…");
        }
    }
    Ok(dest)
}

fn apply_update(app: &AppHandle, installer: &PathBuf) -> Result<(), String> {
    emit(app, "installing", None, "در حال نصب نسخه جدید…");
    let name = installer
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_lowercase();

    #[cfg(target_os = "windows")]
    {
        if name.ends_with(".msi") {
            let path = installer.to_string_lossy().into_owned();
            std::process::Command::new("msiexec")
                .args(["/i", path.as_str(), "/passive", "/norestart"])
                .spawn()
                .map_err(|e| e.to_string())?;
        } else {
            // NSIS current-user installer, silent; it replaces the old
            // version in place — no uninstall needed.
            std::process::Command::new(installer)
                .arg("/S")
                .spawn()
                .map_err(|e| e.to_string())?;
        }
        emit(app, "done", Some(100), "نصب شروع شد؛ برنامه بسته می‌شود و نسخه جدید جایگزین می‌شود.");
        let app2 = app.clone();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(1200));
            app2.exit(0);
        });
        return Ok(());
    }

    #[cfg(target_os = "macos")]
    {
        if name.ends_with(".app.tar.gz") {
            // Extract the new .app and replace the installed bundle.
            let tmp = std::env::temp_dir().join("kvmouse-update-extract");
            let _ = std::fs::remove_dir_all(&tmp);
            std::fs::create_dir_all(&tmp).map_err(|e| e.to_string())?;
            let tar_path = installer.to_string_lossy().into_owned();
            let tmp_path = tmp.to_string_lossy().into_owned();
            let ok = std::process::Command::new("tar")
                .args(["-xzf", tar_path.as_str(), "-C", tmp_path.as_str()])
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if !ok {
                return Err("استخراج نسخه جدید ناموفق بود".into());
            }
            let new_app = std::fs::read_dir(&tmp)
                .map_err(|e| e.to_string())?
                .filter_map(|e| e.ok())
                .map(|e| e.path())
                .find(|p| p.extension().map(|x| x == "app").unwrap_or(false))
                .ok_or("فایل برنامه در بسته پیدا نشد")?;
            let dest = PathBuf::from("/Applications").join(new_app.file_name().unwrap());
            let script = format!(
                "sleep 1; rm -rf '{}'; cp -R '{}' '{}'; open '{}'",
                dest.display(),
                new_app.display(),
                dest.display(),
                dest.display()
            );
            std::process::Command::new("sh")
                .args(["-c", &script])
                .spawn()
                .map_err(|e| e.to_string())?;
            emit(app, "done", Some(100), "نسخه جدید نصب و دوباره باز می‌شود.");
            let app2 = app.clone();
            std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(800));
                app2.exit(0);
            });
            return Ok(());
        }
        // DMG fallback: open it for drag-install.
        std::process::Command::new("open")
            .arg(installer)
            .spawn()
            .map_err(|e| e.to_string())?;
        emit(app, "done", Some(100), "فایل نصب باز شد؛ KVMouse را به Applications بکش.");
        return Ok(());
    }

    #[allow(unreachable_code)]
    Err("سیستم‌عامل پشتیبانی نمی‌شود".into())
}

#[tauri::command]
pub async fn install_update(app: AppHandle) -> Result<UpdateInfo, String> {
    let info = tauri::async_runtime::spawn_blocking(fetch_latest)
        .await
        .map_err(|e| e.to_string())??;
    if !info.update_available {
        emit(&app, "uptodate", None, "آخرین نسخه را داری ✓");
        return Ok(info);
    }
    let url = info.download_url.clone().ok_or("فایل نصب پیدا نشد")?;
    let name = info
        .asset_name
        .clone()
        .unwrap_or_else(|| "KVMouse-installer".to_string());
    emit(&app, "downloading", Some(0), "در حال دانلود به‌روزرسانی…");
    let app2 = app.clone();
    let path = tauri::async_runtime::spawn_blocking(move || download(&app2, &url, &name))
        .await
        .map_err(|e| e.to_string())?
        .inspect_err(|e| emit(&app, "error", None, e))?;
    apply_update(&app, &path).inspect_err(|e| emit(&app, "error", None, e))?;
    Ok(info)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_compare() {
        assert!(is_newer("v1.2.0", "1.1.0"));
        assert!(is_newer("1.10.0", "1.9.9"));
        assert!(!is_newer("v1.1.0", "1.1.0"));
        assert!(!is_newer("v1.0.9", "1.1.0"));
    }

    #[test]
    fn asset_pick() {
        let names = vec![
            "KVMouse_1.2.0_universal.dmg",
            "KVMouse_universal.app.tar.gz",
            "KVMouse_1.2.0_x64-setup.exe",
            "KVMouse_1.2.0_x64_en-US.msi",
        ];
        assert_eq!(pick_asset(&names, "windows"), Some("KVMouse_1.2.0_x64-setup.exe"));
        assert_eq!(pick_asset(&names, "mac"), Some("KVMouse_universal.app.tar.gz"));
    }
}
