<div align="center">

<br>

<img src="docs/screenshots/logo.png" alt="App Warden Logo" width="112" height="112" />

<br><br>

# **App Warden**

### A clean, privacy-first Android app inspector and security scanner built with Material 3 Expressive.

<br>

![Android](https://img.shields.io/badge/Android-8.0%2B%20(API%2026--35)-3DDC84?style=for-the-badge&logo=android&logoColor=white)
![Kotlin](https://img.shields.io/badge/Kotlin-Jetpack%20Compose-7F52FF?style=for-the-badge&logo=kotlin&logoColor=white)
![Material 3](https://img.shields.io/badge/Design-Material%203%20Expressive-1A1C22?style=for-the-badge&logo=materialdesign&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-blue?style=for-the-badge)
![Release](https://img.shields.io/github/v/release/Unicorn-Artist/App-Warden?style=for-the-badge&label=Latest%20Release&color=10B981)

<br>

[About](#-about) • [Screenshots](#-screenshots) • [Features](#-features) • [Download & Setup](#-download--setup) • [Credits](#-inspirations--credits)

<br>

</div>

---

<br>

## ✨ About

I built **App Warden** as a personal side project because I wanted a straightforward, dark AMOLED tool to inspect the apps sitting on my phone — permissions, embedded trackers, manifest flags, CVEs, and APK hashes — without digging through cluttered menus or ad-heavy security apps.

Everything runs right on your device, your VirusTotal API key stays encrypted in the Android Keystore, and there are zero analytics or telemetry SDKs inside App Warden itself.

<br>

> **A small note:** This is a personal hobby project built out of curiosity — please go easy on the judging! Because it's just a personal side project, **updates won't be frequent** (I'll tweak things whenever I get free time). Feedback, bug reports, and pull requests are always welcome.
>
> **Disclaimer:** App Warden's scans, scores, and rule checks are informational helpers to give you better visibility into installed apps and APKs. They are not a replacement for full endpoint protection or professional security auditing.

<br>

---

## 📸 Screenshots

<br>

<div align="center">

<table>
  <tr>
    <td align="center" width="215">
      <img src="docs/screenshots/installed-apps.jpg" alt="Installed Apps" width="200" /><br>
      <sub><b>Installed Apps</b><br>VT, Audit, CVE, Trackers & Perm</sub>
    </td>
    <td align="center" width="215">
      <img src="docs/screenshots/system-apps.jpg" alt="System Apps" width="200" /><br>
      <sub><b>System Apps</b><br>376 packages & live VT status</sub>
    </td>
    <td align="center" width="215">
      <img src="docs/screenshots/analyzer.jpg" alt="App Analyzer" width="200" /><br>
      <sub><b>Analyzer</b><br>Per-app risks & quick fixes</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="215">
      <img src="docs/screenshots/actions.jpg" alt="Recommended Actions" width="200" /><br>
      <sub><b>Recommended Actions</b><br>Tailored one-tap fixes</sub>
    </td>
    <td align="center" width="215">
      <img src="docs/screenshots/settings.jpg" alt="Settings" width="200" /><br>
      <sub><b>Settings</b><br>Encrypted VT key & scan modes</sub>
    </td>
    <td align="center" width="215">
      <img src="docs/screenshots/logo.png" alt="App Warden Emblem" width="120" /><br>
      <sub><b>Pure OLED #000000</b><br>Material 3 Expressive</sub>
    </td>
  </tr>
</table>

</div>

<br>

---

## 🔍 Features

<br>

### Flexible Scan Modes

Choose how deep each scan goes right from the split button on the Home card — or set your favorite default in **Settings → Default Scan Type**:

| Mode | What it does |
| :--- | :--- |
| **Full Scan** *(Default)* | Updates Exodus trackers, CVEs, and security rules, checks all permissions and OWASP rules, and scans app hashes with VirusTotal. |
| **Hash Scan (VirusTotal)** | Checks app SHA-256 hashes on 65+ VirusTotal engines using your saved trackers, CVEs, permissions, and OWASP rules. |
| **Cloud Sync Scan** | Downloads the latest Exodus trackers, OSV.dev CVEs, and security rules, then checks permissions and OWASP rules without using VT quota. |
| **Offline Scan** | Checks locally cached rules, permissions, and OWASP security privately on your device with no internet or VirusTotal. |

*(If no VirusTotal API key is configured, Full Scan falls back to Cloud Sync Scan and Hash Scan falls back to Offline Scan automatically.)*

<br>

### Core Capabilities

- **On-Device OWASP Mobile Top 10 Checks:** Fast single-pass DEX and manifest inspection covering credential leaks (**M1**), cleartext traffic & HTTP endpoints (**M5**), misconfigurations (**M8**), broad storage exposure (**M9**), and weak cryptography (**M10**).
- **Android IPC & Security Tips Audit (`X/18`):** Checks exported activities, services, broadcast receivers (properly exempting OS-protected broadcasts), content providers, backup flags, `debuggable`, `testOnly`, and SDK baselines.
- **Special Privilege Auditing & Actions:** Flags sensitive access like **Accessibility**, **Display Over Other Apps**, **Device Admin**, **Notification Access**, **Usage Access**, and **Install Unknown Apps** — with one-tap Android Settings shortcuts and automatic `ON_RESUME` re-verification.
- **External APK Analyzer:** Inspect `.apk` files before installing them via the **Scan APK File** picker or `Open with App Warden`, with URI validation, ZIP magic checking, and a 512 MB cap.
- **AI Summary Helper:** Tap the sparkle star button inside any app's details to copy a complete, neatly formatted security report (metadata, VT verdict, 18 Audit checks, CVEs, trackers, permissions, and signatures) ready for Gemini or your favorite assistant.
- **Separate Severity Notifications:** Independent Android notification channels for **High**, **Medium**, and **Low** risk alerts so you can tune them directly in Android App Info.
- **Compact Telemetry & Fast Filtering:** Fixed split **Sort by** pill, scrollable severity/category filters, smooth marquee scrolling for long names, and consistent neutral `Unscanned` pills.

<br>

---

## 📦 Download & Setup

<br>

### Install from Releases

Grab the latest signed APK from the **[GitHub Releases](https://github.com/Unicorn-Artist/App-Warden/releases)** page:

- **`app-universal-release.apk`** — Works on all Android 8.0+ (API 26–35) phones and emulators.
- **`app-arm64-v8a-release.apk`** — Smaller build for modern 64-bit ARM devices.
- **`app-armeabi-v7a-release.apk`** — Smaller build for older 32-bit ARM devices.
- **`app-x86_64-release.apk` / `app-x86-release.apk`** — For Android emulators and x86 devices.

<br>

### Add a Free VirusTotal API Key *(3 quick steps)*

VirusTotal is completely optional — Offline Scan and Cloud Sync Scan work out of the box without a key.

1. Create a free account at [virustotal.com](https://virustotal.com) and copy your **64-character API key** from your profile's API Key page.
2. Open **App Warden → Settings → VirusTotal Key**, paste it in, and tap **Save Key**.
3. Tap **Test Quota** to confirm **`Connected`** and view your live minute, hour, day, and month limits.

Your key is encrypted on-device with **Android Keystore (AES-256-GCM)** and is only sent directly to VirusTotal over HTTPS.

<br>

---

## 🛠️ Building from Source

```bash
git clone https://github.com/Unicorn-Artist/App-Warden.git
cd App-Warden
./gradlew :app:assembleDebug :app:assembleRelease
```

Requires **JDK 17** and **Android SDK 35**. To sign release builds locally, create a gitignored `keystore.properties` file in the root directory:

```properties
storeFile=your-release.jks
storePassword=YOUR_PASSWORD
keyAlias=YOUR_ALIAS
keyPassword=YOUR_PASSWORD
```

<br>

---

## 🤝 Inspirations & Credits

<br>

App Warden wouldn't exist without the awesome open-source projects, security databases, and design work that inspired it:

- **[AppManager](https://github.com/muntashirakon/AppManager)** by MuntashirAkon — for pioneering thorough, open-source Android app inspection.
- **[helper-for-morphe](https://github.com/rushiranpise/helper-for-morphe)** — for the clean VirusTotal v3 `/overall_quotas` check and report parsing approach.
- **[Exodus Privacy](https://exodus-privacy.eu.org/)** — for open tracker signatures and keeping mobile privacy transparent.
- **[OSV.dev](https://osv.dev/)** & **[NVD NIST](https://nvd.nist.gov/)** — for public vulnerability and CVE feeds.
- **[OWASP MASVS / MASTG](https://github.com/OWASP/owasp-mastg)** & **[Android Security Tips](https://developer.android.com/privacy-and-security/security-tips)** — for practical mobile security testing guidance.
- **SecAudit / Droynis** — for inspiration around actionable on-device security checks and hardening flows.
- **[BitChord](https://github.com/kushagrasinghx/BitChord)** & **[Zenith](https://github.com/1372Slash/Zenith)** — for the clean, breathable README layout and Material 3 presentation inspiration.

<br>

---

<div align="center">

<br>

Released under the [MIT License](LICENSE).

<br>

*Built with care, Kotlin, and too much coffee.*

<br>

</div>
