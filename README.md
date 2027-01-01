# KVMouse 🖱️

**One mouse, one keyboard, two computers — no lag, no cloud, no cables.**

KVMouse shares a single mouse, keyboard and clipboard between two computers on
your local network. Move the cursor to the edge of one screen and it crosses
over to the other machine, exactly like a second monitor — except the other
screen is a whole different computer. Windows ↔ Windows, macOS ↔ macOS and
Windows ↔ macOS are all supported.

Built with **Rust + Tauri v2**, so the app is small, native and fast on both
platforms.

## What's new in 1.6.0

- Mac mouse/trackpad speed fixed on Windows: per-computer sensitivity slider
  (Mac default 2.2x) with a gentle acceleration curve; fractional movement
  is preserved instead of being rounded away.
- Not Responding / hang fixed: one persistent hook thread per app (hooks no
  longer stack up on every reconnect), hooks never block on locks or the
  network, the outbound queue is bounded, and a silent peer is declared
  dead after 7s so the cursor is never trapped on a ghost connection.
- Direction modal: only the computer that initiates the connection picks
  which side the other screen is on; the peer applies the opposite edge
  automatically. Mac-to-Mac and Windows-to-Windows work the same way.
- File transfer section added (disabled for now, until the core is stable);
  drag, middle-click and horizontal scroll now cross over too.

## What's new in 1.5.0

- Fixed connected/disconnected flapping: session generations kill stale
  network tasks on restart instead of letting them fight the new session.
- Deterministic auto-connect: the same side always dials, so Mac→Windows
  and Windows→Mac behave identically; no click needed when a peer appears.
- macOS permissions: the event tap itself is the ground truth, so granted
  permissions are recognized even when TCC checks disagree on unsigned builds.
- Codip component system UI: consistent native-feel controls, correct
  icon/text sizing, and an at-a-glance status strip.

## What's new in 1.4.0

- True bidirectional mouse + keyboard: both computers capture and apply input; cross either edge (or press F8) to switch control.
- macOS permissions panel: Accessibility + Input Monitoring are requested and live-checked; capture auto-activates after granting, with clear in-app errors instead of silent failure.
- Smaller Codip window (440×680), minimize/close to tray or menu bar, embedded xtrim font, proper SVG icons and Codip logo.
- Cursor is never trapped when no peer is connected.

## Why KVMouse

- **Zero-lag by design** — mouse moves are coalesced to the latest position,
  writes are batched into a single syscall, and the input hot path uses a
  compact binary protocol (9 bytes per mouse move) over TCP with
  `TCP_NODELAY`. No JSON, no WebSocket, no polling on the hot path.
- **Fully offline** — direct local Wi-Fi/LAN connection only. Public internet
  IPs are rejected (RFC1918 / link-local only), there are zero DNS queries
  and zero external servers. Nothing ever leaves your network.
- **End-to-end encrypted** — every mouse, keyboard and clipboard packet is
  encrypted and authenticated (details below).
- **Clipboard sharing** — copy on one machine, paste on the other.
- **Edge switching** — pick which screen edge crosses to the other computer.

## How it works

1. Install KVMouse on both computers and connect them to the same local
   network (Wi-Fi or LAN).
2. Open the app on both machines and enter the same pairing **PIN**
   (an optional passphrase can be added for extra security).
3. Choose the screen edge that leads to the other computer.
4. Push your cursor through that edge — mouse, keyboard and clipboard now
   control the other machine. Push back to return.

The first connection pins the other device's identity fingerprint
(`trusted_peer.pub`), so from then on KVMouse only ever talks to your paired
machine — a single-peer lock.

## Security

- Ephemeral **X25519** Diffie–Hellman key exchange (perfect forward secrecy)
- **Ed25519** device identity keys with automatic two-device fingerprint
  pinning
- **HKDF-SHA256** key derivation bound to the pairing PIN, optional
  passphrase and both session nonces
- **HMAC-SHA256** mutual authentication with constant-time comparison
- **ChaCha20-Poly1305** AEAD encryption on every input and clipboard packet
- Strict monotonic anti-replay sequence numbers
- Brute-force protection: 3 failed attempts → 30s IP cooldown
- Session keys are wiped from RAM on disconnect (**zeroize**)

## Install

Download the latest build from
[**Releases**](https://github.com/ali-zangene/mouse/releases):

- **Windows** — `KVMouse_…_x64-setup.exe` (installer) or `KVMouse_…_x64_en-US.msi`
- **macOS** — `KVMouse_…_universal.dmg` (Intel + Apple Silicon)

> macOS may warn about an unidentified developer on first launch:
> right-click the app → **Open**, or allow it in
> **System Settings → Privacy & Security**.

## Build from source

Requirements: Rust (stable), Node.js.

```bash
npm install
npm run tauri build
```

- **GitHub Actions**: every push to `main` builds Windows + macOS installers
  and publishes them to Releases.
- **Local Windows**: run `build_windows_installer.bat`
- **Local macOS**: run `chmod +x build_mac_dmg.command && ./build_mac_dmg.command`

## Roadmap

- [ ] File drag & drop between machines
- [ ] More than two computers
- [ ] Linux support
- [ ] Auto-start on login / tray mode

---

<div dir="rtl" lang="fa">

# KVMouse 🖱️ — یک موس، یک کیبورد، دو سیستم

**بدون لگ، بدون اینترنت، بدون کابل.**

KVMouse موس، کیبورد و کلیپ‌بورد یک سیستم را با سیستم دوم روی شبکه محلی به
اشتراک می‌گذارد. نشانگر موس را به لبه صفحه می‌برید و وارد سیستم دیگر
می‌شود؛ دقیقاً مثل مانیتور دوم، با این تفاوت که آن طرف یک کامپیوتر کامل
دیگر است. ویندوز ↔ ویندوز، مک ↔ مک و ویندوز ↔ مک پشتیبانی می‌شوند.

برنامه با **Rust + Tauri v2** ساخته شده؛ کوچک، نیتیو و سریع روی هر دو
پلتفرم.

## چرا KVMouse؟

- **بدون لگ** — حرکت‌های موس به آخرین موقعیت فشرده می‌شوند، ارسال‌ها دسته‌ای
  و در یک مرحله انجام می‌شود و مسیر اصلی ورودی با پروتکل باینری فشرده
  (فقط ۹ بایت برای هر حرکت موس) روی TCP با `TCP_NODELAY` کار می‌کند.
- **کاملاً آفلاین** — فقط اتصال مستقیم روی شبکه محلی (Wi-Fi/LAN). آی‌پی‌های
  عمومی اینترنت رد می‌شوند، هیچ درخواست DNS و هیچ سرور خارجی در کار نیست؛
  هیچ داده‌ای از شبکه شما بیرون نمی‌رود.
- **رمزنگاری سرتاسری** — همه بسته‌های موس، کیبورد و کلیپ‌بورد رمزنگاری و
  احراز هویت می‌شوند.
- **اشتراک کلیپ‌بورد** — روی یک سیستم کپی کنید، روی دیگری پیست کنید.
- **جابه‌جایی از لبه صفحه** — خودتان انتخاب می‌کنید کدام لبه صفحه به سیستم
  دیگر راه داشته باشد.

## روش استفاده

۱. KVMouse را روی هر دو سیستم نصب کنید و هر دو را به یک شبکه محلی وصل کنید.
۲. برنامه را روی هر دو سیستم باز کنید و **PIN** یکسانی وارد کنید (برای امنیت
بیشتر می‌توانید رمز عبور هم اضافه کنید).
۳. لبه صفحه‌ای که به سیستم دیگر می‌رسد را انتخاب کنید.
۴. نشانگر را از آن لبه رد کنید؛ حالا موس، کیبورد و کلیپ‌بورد سیستم دیگر را
کنترل می‌کنید. برای برگشت، نشانگر را برگردانید.

در اولین اتصال، اثر انگشت هویتی سیستم مقابل ذخیره می‌شود
(`trusted_peer.pub`) و از آن به بعد KVMouse فقط با همان سیستم جفت‌شده صحبت
می‌کند.

## امنیت

- تبادل کلید **X25519** با محرمانگی پیشرو (Perfect Forward Secrecy)
- کلید هویتی **Ed25519** و قفل شدن روی اثر انگشت سیستم مقابل
- مشتق‌سازی کلید با **HKDF-SHA256** بر پایه PIN، رمز عبور اختیاری و
  نانس‌های هر دو طرف
- احراز هویت دوطرفه با **HMAC-SHA256**
- رمزنگاری **ChaCha20-Poly1305** روی همه بسته‌های ورودی و کلیپ‌بورد
- شماره توالی ضد بازپخش (Anti-Replay)
- محافظت در برابر حدس PIN: سه تلاش ناموفق ← ۳۰ ثانیه مسدودی آی‌پی
- پاک شدن کلیدهای نشست از حافظه هنگام قطع اتصال

## نصب

آخرین نسخه را از
[**Releases**](https://github.com/ali-zangene/mouse/releases) دانلود کنید:

- **ویندوز** — فایل `KVMouse_…_x64-setup.exe` یا `KVMouse_…_x64_en-US.msi`
- **مک** — فایل `KVMouse_…_universal.dmg` (اینتل + اپل سیلیکون)

> در مک ممکن است اولین بار هشدار توسعه‌دهنده ناشناس ببینید: روی برنامه
> راست‌کلیک کنید و **Open** را بزنید، یا از
> **System Settings → Privacy & Security** اجازه بدهید.

## ساخت از سورس

پیش‌نیاز: Rust و Node.js.

```bash
npm install
npm run tauri build
```

## نقشه راه

- [ ] کشیدن و رها کردن فایل بین دو سیستم
- [ ] پشتیبانی از بیش از دو سیستم
- [ ] نسخه لینوکس
- [ ] اجرای خودکار هنگام ورود و حالت سینی سیستم

</div>

---

Built by [Ali Zangene — Codip](https://codip.ir) · ali@codip.ir

## ✨ نسخه ۱.۱.۰ — کشف خودکار سیستم‌ها

دیگر لازم نیست IP وارد کنید: KVMouse را روی هر دو سیستم باز کنید؛ هر سیستم، سیستم دیگر را خودکار در شبکه محلی پیدا می‌کند و اسمش در بخش «سیستم‌های پیدا شده» ظاهر می‌شود. روی «اتصال و کنترل» بزنید (PIN هر دو سیستم باید یکی باشد)، بعد موس را به لبه صفحه ببرید.

اگر سیستمی دیده نشد: هر دو روی یک وای‌فای/شبکه باشند، شبکه ویندوز روی Private باشد و فایروال اجازه KVMouse (پورت‌های 8765 و 8766) را داده باشد. اتصال دستی با IP هم همچنان ممکن است.

### v1.1.0 — Automatic discovery
Open KVMouse on both computers on the same network; each finds the other automatically (UDP broadcast on port 8766). Click "Connect" on the other system's card (PIN must match), then move the mouse to the screen edge. Manual IP entry remains as fallback. Allow KVMouse through the firewall (ports 8765/8766) and keep the Windows network profile Private.

## 🔄 نسخه ۱.۲.۰ — به‌روزرسانی خودکار و رابط کدیپ

KVMouse حالا خودش به‌روز می‌شود: هنگام باز شدن، آخرین نسخه را از GitHub Releases بررسی می‌کند و اگر نسخه جدیدی باشد، بنر به‌روزرسانی نشان می‌دهد؛ با یک کلیک دانلود و روی همان نسخه قبلی نصب می‌شود (بدون حذف و نصب دستی). دکمه «بررسی به‌روزرسانی» هم در بخش «درباره ما» هست. رابط کاربری با استایل کدیپ بازطراحی شد: سکشن‌های مرتب (شروع سریع، سیستم‌های پیدا شده، این سیستم، تنظیمات انتقال، درباره ما).

### v1.2.0 — In-app updates & Codip UI
KVMouse now updates itself from GitHub Releases: it checks on startup, shows an update banner, and installs the new version in place with one click — no uninstall/reinstall. A manual "Check for updates" button lives in the About section. The UI was redesigned in Codip style with tidy sections (Quick start, Discovered systems, This device, Settings, About).


### نسخه ۱.۴.۰

- موس و کیبورد هر دو سیستم در هر دو جهت کار می‌کنند؛ از لبه هر صفحه که رد شوی، همان سیستم را کنترل می‌کنی (یا کلید F8).
- پنل دسترسی‌های مک: هر دو دسترسی Accessibility و Input Monitoring درخواست و زنده بررسی می‌شوند و بعد از دادن دسترسی، کپچر بدون بستن برنامه فعال می‌شود.
- پنجره کوچک‌تر با ظاهر کدیپ، مینیمایز به تری و فونت اکستریم.
