# WEBGUARD Browser Extension (Chrome MV3 & Firefox WebExtensions)

## Features
- Real-time URL classification and 0–100 security score badge via WEBGUARD backend (`/api/extension/check`).
- Passive DOM inspection (`content.js`) detecting third-party script hosts, mixed content, and cross-origin password form actions.
- High-risk download & double-extension executable alerts (`downloads.onCreated`).
- Auto-expiring temporary permissions backed by `chrome.alarms`.
- Allowlist/blocklist & Emergency Protection Mode synchronization.

## Installation (Chrome / Edge / Brave)
1. Open `chrome://extensions` and enable **Developer mode**.
2. Click **Load unpacked** and select this `extension/` folder.
3. Ensure the WEBGUARD server is running on `http://localhost:3000`.

## Installation (Firefox)
1. Copy `manifest.firefox.json` over `manifest.json` (or load via `about:debugging#/runtime/this-firefox` -> **Load Temporary Add-on**).
