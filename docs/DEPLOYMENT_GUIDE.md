# WEBGUARD Installation & Deployment Guide

## Prerequisites
- Node.js 22+
- Optional external API keys configured as server-side environment variables:
  - `GEMINI_API_KEY` (for AI-assisted explainable threat summaries)
  - `GOOGLE_SAFE_BROWSING_API_KEY` (optional)
  - `VIRUSTOTAL_API_KEY` (optional)
  - `ADMIN_BOOTSTRAP_PASSCODE` (optional passcode for claiming Admin access)

## Local Development
```bash
npm install
npm run dev
```
The server starts on `http://localhost:3000`.

## Running Security Tests
```bash
npm test
```

## Production Build & Start
```bash
npm run build
NODE_ENV=production npm start
```

## Browser Extension Setup
Load the `/extension` directory as an unpacked extension in Chrome/Edge (`chrome://extensions`) or temporary add-on in Firefox (`about:debugging`) using `manifest.firefox.json`.
