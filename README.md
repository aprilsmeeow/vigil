# Vigil

**Free, lightweight Windows security that stays out of your way — built for gamers who run cheats and for anyone who just wants a clean PC, with no subscription or nagging.**

Vigil is an open-source (GPL-3.0) malware and cheat-loader scanner for Windows 11. It scans on-demand by default with zero background footprint, never installs a kernel driver, never blocks your downloads or game installs, and never deletes anything automatically. Quarantine moves files to a reversible vault. A file is deleted permanently only when you click **Delete permanently** and confirm.

**Compatibility:** Supports Windows 11 23H2, 24H2, 25H2 and 26H2. Linux and macOS are not supported.

## What it does

- **Cheat-aware verdicts:** Plain cheats and loaders get a calm **"Cheat, looks clean"** label (no red alerts or pop-ups). Loaders only escalate to **Suspicious** or **Harmful** (with the specific reason shown) when they exhibit harmful traits.
- **Built-in Cheat Harm Check:** Specifically inspects binaries for Discord token theft, browser password/cookie DB access, exfiltration via Discord webhooks / Telegram bots / paste sites, RATs, crypto miners, clipboard wallet clippers, ransomware patterns, and unnecessary startup persistence.
- **One-click "Mark safe":** Mark a file safe in one click with no confirmation spam and have Sentry watch it. This turns on **Sentry**, which learns its normal scope (your game folder and config) and only alerts — or quarantines if you opt in — if it reaches for passwords, tokens, wallets, or unusual network targets. Manage these files in **Sentry > Marked safe**. Anti-cheat and game processes (e.g. War Thunder `aces.exe`, Easy Anti-Cheat, BattlEye, Vanguard) are never touched.
- **Broad offline detection:** Ships with **303** GPL-3.0-compatible YARA rules (curated from YARA-Forge Core plus Vigil's cheat-harm rules), **15,000** active malware SHA-256 hashes, and **2,246** vulnerable BYOVD drivers from LOLDrivers — all scanned locally with manual, user-triggered updates and optional free hash-only VirusTotal / MalwareBazaar lookups.
- **Packer-friendly scoring:** Packers like Themida, VMProtect, and UPX are scored **Low (Informational)** on their own unless harmful traits are also present.
- **Forensic History, Family Tree & Remediation:** Per-detection timeline (Prefetch, Amcache, ShimCache, Event Logs, Path history via NTFS USN journal & Zone.Identifier), Family Tree drop/copy/persistence graph, Stop & Quarantine, Quarantine on reboot, tamper checks, and offline scan guidance (including bootable USB rescue scanner steps when Microsoft Defender isn't installed).
- **Manual updates:** Click **Check for updates** in Settings to see whether a newer release is on GitHub. **Update now** downloads the installer into `%TEMP%\vigil-update`, checks its SHA-256 against the release's `SHA256SUMS.txt`, and starts the installer, which upgrades Vigil in place. The download is removed the next time Vigil starts. Nothing is checked or downloaded in the background.
- **Sentry:** Optional passive monitoring. It watches your Downloads folder and files you marked safe, records which program dropped an executable, and can alert quietly. By default it ignores high-volume file read and write events to keep CPU use low.
- **Help guide:** **? Help** at the bottom of the sidebar explains scans, verdicts, buttons, Sentry, scheduling, admin mode, updates and privacy.
- **Optional admin mode:** Turn on **Always run as admin (no prompt)** in Settings to open Vigil elevated without a UAC prompt each time. Vigil keeps a protected copy in Program Files so other programs can't hijack it.

## Windows SmartScreen warning

Vigil isn't code-signed yet. It's a small personal project, and code-signing certificates cost money, so signing will come later if the project grows. Because of that, Windows SmartScreen may show **"Windows protected your PC"** the first time you run it. Click **More info**, then **Run anyway**. You can verify your download against the `SHA256SUMS.txt` file on each release, and the full source code is here to review or build yourself.

## Building from source

Requires Node.js 20+, Rust (1.92+), and the Tauri v2 prerequisites on Windows 11.

```bash
npm install
npm run build:release
```

`npm run build:release` runs `tauri build` with Tauri's `custom-protocol` feature, which bundles the UI inside the executable. To cross-compile the Windows x64 exe from Linux with cargo-xwin, use `npm run build:release:windows`. Don't build releases with plain `cargo build --release`: without `custom-protocol` the app tries to load the dev server (`http://127.0.0.1:5173`) instead of its own UI, so release builds without that feature are refused.

## Privacy & License

- **Privacy:** Vigil collects no telemetry. All scans, YARA rules, hash lists, and driver checks run 100% offline. Network requests happen only when you click a hash lookup, a manual database update, or **Check for updates** in Settings. API keys are stored in Windows Credential Manager.
- **License:** [GNU General Public License v3.0 or later](LICENSE). Third-party dataset attributions and licenses are listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
