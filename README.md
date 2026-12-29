<div align="center">
  <img src="public/vigil-logo.svg" alt="Vigil logo" width="88" height="88">

  <h1>Vigil</h1>

  <p>A clean, lightweight malware scanner for Windows 11, with every action under your control.</p>

  <p>Version 1.1.0</p>
</div>

Vigil is built with Rust, Tauri v2, React, and TypeScript. It scans on demand by default. It installs no kernel driver and no background service, and it does not block installs or downloads or intercept network traffic.

## Features

- **Scanning.** Run a Quick scan of common locations, a Full scan, or a Custom scan of any folder. Detection uses built-in and custom YARA-style rules and includes ZIP archives.
- **Explained severity.** Each detection's severity is based on signature confidence, behavior, file location, and digital signature, with the reasoning shown.
- **Classification.** Detections are labeled Malicious, Cheat Loader, or Obfuscated/Packed (such as Themida), each with a confidence level.
- **Family Tree.** See the processes a detection launched, the files it dropped, copies of itself, embedded payloads, and related startup entries.
- **History & Path history.** Read-only per-detection timeline from Windows Prefetch, Amcache, ShimCache, Event Logs, shortcuts, and sensitive-file access correlation, plus a path journey from the NTFS USN change journal, download origin (Zone.Identifier), and Volume Shadow Copies.
- **Reversible quarantine.** Vigil never deletes files. Removing a detection moves it to quarantine, and you can restore a single file or an entire family with integrity checks. Use **Stop & Quarantine** for running threats (protected system, PPL, and anti-cheat processes are never terminated) or **Quarantine on Reboot** for locked files.
- **Deep checks.** Full and Custom scans can inspect memory for injected code, audit drivers against known vulnerable drivers, and review startup entries.
- **Optional Sentry.** Off by default, Sentry watches files you marked safe and new downloads, and sends quiet notifications. Turn on **Guard Everything** to also watch for suspicious access to private data, remote-access tools, keylogging, and screen capture. Sentry only alerts unless you enable auto-quarantine.
- **Scheduling and reports.** Schedule daily, weekly, or monthly scans, review your scan history, and export reports as HTML or PDF.
- **Tamper alert & Offline scan guidance.** Verifies Vigil's own files at startup with a Credential Manager-keyed HMAC, alerts on unexpected previous shutdowns, checks for rootkit cross-view indicators, and guides you through Microsoft Defender Offline when needed.
- **Online hash lookup.** Optionally look up a file's hash on [VirusTotal](https://www.virustotal.com/) or [MalwareBazaar](https://bazaar.abuse.ch/) using your own free API key.

## Privacy

Vigil collects no telemetry. The only file information sent online is a file's hash, and only when you add your own VirusTotal or MalwareBazaar key and request a lookup. Files themselves are never uploaded. Scans work fully offline. You can also choose to download an updated driver list from LOLDrivers.

## Using Vigil

Start a scan from the **Dashboard**, then review findings in **Threats** and **Classification**. You can inspect the resources each detection can access and has accessed, move it to quarantine, or mark it safe. Vigil rechecks files marked safe on later scans and flags any changes.

Add optional API keys, custom rule folders, and safe-file settings from the Settings drawer. All Sentry settings are in the **Sentry** tab.

## Build on Windows 11

Requirements:

- Rust 1.92 or later (stable)
- Node.js 20 or later
- Visual Studio C++ Build Tools
- Microsoft Edge WebView2

```powershell
git clone https://github.com/aprilsmeeow/vigil.git
cd vigil
npm install
npm run tauri build
```

The installer is created in `target/release/bundle/`. To run the app during development, use `npm run tauri dev`.

**Sentry needs admin for behavior monitoring.** Enable Sentry, then use **Relaunch as Admin** in the Sentry tab to monitor behavior or use Guard Everything.

API keys are optional. If you add a VirusTotal or MalwareBazaar key, Vigil keeps it in Windows Credential Manager instead of a plain settings file.

## Windows SmartScreen warning

Vigil isn't code-signed yet. It's a small personal project, and code-signing certificates cost money, so signing will come later if the project grows. Because of that, Windows SmartScreen may show "Windows protected your PC" the first time you run it. Click **More info**, then **Run anyway**. You can verify your download against the SHA-256 checksums in the release, and the full source is available to review and build yourself.

## Project structure

- `src/` and `public/`: the React and TypeScript interface and its assets
- `scanner-core/`: the Rust scanning, monitoring, and quarantine engine
- `src-tauri/`: the Tauri desktop application

## License

Vigil is free software, licensed under the GNU General Public License v3.0 or later ([GPL-3.0](LICENSE)).
