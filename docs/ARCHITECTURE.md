# WEBGUARD System Architecture

## 1. High-Level Overview
WEBGUARD is a modular Zero Trust website security, authentication, and privacy protection platform combining:
1. **Browser Extension Layer (Chrome MV3 & Firefox WebExtensions)**: Passive DOM monitoring, download inspection hooks, temporary permission expiry (`chrome.alarms`), and real-time badge indicators.
2. **Backend Security Orchestrator (Node.js / Express / TypeScript)**:
   - **SSRF Guard (`ssrfGuard.ts`)**: Blocks loopback, RFC1918 private, and link-local metadata IP ranges before any outbound connection.
   - **Module A — URL Intelligence Engine (`urlEngine.ts`)**: Protocol, IP-host, IDN homograph/Punycode, Levenshtein typosquatting, DNS SPF/DMARC, RDAP domain age, redirect chains, HTTP security headers, and threat feeds (URLhaus, Google Safe Browsing, VirusTotal, local IOC feed).
   - **Module B — SSL/TLS Validation Engine (`tlsEngine.ts`)**: Live TLS handshake inspecting X.509 chain, CA issuer, hostname match, expiry, protocol version, and cipher strength, explicitly separating certificate validity from domain trustworthiness.
   - **Module C — Dependency & SBOM Engine (`dependencyEngine.ts`)**: Parses external scripts/styles/frames, flags mixed content and trackers, matches library versions against known CVEs, detects cross-origin credential-harvesting forms, and generates CycloneDX 1.5 SBOMs.
   - **Module D/E/Adv — Permission, Download & AI Threat Engines**: Temporary/one-time permission lifecycle with expiry, static PE/ELF/double-extension/SHA-256 download scanner, and explainable Gemini AI threat analysis via `@google/genai` Interactions API.
3. **Persistence Layer**: SQLite (`node:sqlite`) runtime store + PostgreSQL reference migrations (`database/migrations/`).

## 2. Component Diagram
```mermaid
flowchart LR
  User[User Browser + WEBGUARD Extension] -->|HTTPS / REST| API[Express API Gateway + Rate Limiter]
  WebUI[React + TypeScript Dashboard] -->|Bearer Token| API
  API --> SSRF[SSRF & Input Guard]
  SSRF --> URL[URL & DNS/RDAP Engine]
  SSRF --> TLS[Live TLS Handshake Inspector]
  SSRF --> DEP[Dependency SCA & SBOM Engine]
  API --> DL[Static Download Inspector]
  API --> AI[Gemini AI Threat Explainer]
  API --> DB[(SQLite / PostgreSQL Schema)]
```
