# WEBGUARD — B.Tech Project Presentation (15-Slide Deck)

## Slide 1: Title
**WEBGUARD**: An AI-Assisted Zero Trust Web Security and Privacy Protection Framework with Browser Extension-Based Real-Time Threat Detection

## Slide 2: Problem Statement
- Valid HTTPS certificates do not guarantee a website is safe (phishing sites routinely use free DV certificates).
- Users face supply-chain script attacks, silent third-party tracking, and persistent unnecessary browser permissions.

## Slide 3: Proposed Solution
- Zero Trust Web Protection: Never trust a website permanently; continuously evaluate identity, TLS, dependencies, permissions, and behavior.
- Two-tier design: **Browser Extension** (real-time protection layer) + **Web Dashboard & Backend Engines** (deep analysis & governance).

## Slide 4: System Architecture
- React + TypeScript + Recharts Dashboard
- Express + Node.js Security Micro-Engines + SSRF Guard
- SQLite Runtime Store + PostgreSQL Migrations
- Chrome MV3 & Firefox WebExtensions

## Slide 5: Module A — URL Authentication & Threat Intelligence
- Protocol, IP URLs, IDN Punycode homographs, Levenshtein typosquatting, DNS SPF/DMARC, RDAP domain age, redirect hops, URLhaus/GSB/VirusTotal.

## Slide 6: Module B — SSL/TLS Certificate Validation
- Live TLS handshake inspecting chain depth, issuer CA, SANs, expiry countdown, TLS 1.2/1.3, and cipher strength.

## Slide 7: Module C — Dependency Monitoring, SCA & SBOM
- Identifies third-party scripts, trackers, mixed content, known CVEs (jQuery, Lodash, Axios, Handlebars), and exports CycloneDX 1.5 SBOM.

## Slide 8: Module D & E — Permissions & Behavior Monitoring
- Temporary & one-time permission grants with automatic expiry (`chrome.alarms`), cross-origin password form detection, and unexpected access alerts.

## Slide 9: Module F — Browser Extension
- Real-time score badge, popup security summary, 1-click scan, blocklist toggle, and download warnings.

## Slide 10: AI-Assisted Threat Intelligence & Anti-Phishing
- Gemini 4 Hydrogen structured JSON threat insight grounded strictly in deterministic scan evidence.

## Slide 11: Download Security & Emergency Protection Mode
- Static magic-byte + double-extension + SHA-256 inspection (zero execution) and 1-click Emergency lockdown mode.

## Slide 12: Admin Panel, RBAC & Privacy-First Design
- `scrypt` password hashing, 6-digit TOTP MFA for Admin access, audit logs, and strict exclusion of private user browsing histories.

## Slide 13: Compliance Alignment
- Aligned with OWASP Top 10/ASVS, NIST CSF 2.0, ISO 27001/27701 concepts, CERT-In directions, India DPDP Act 2023, and GDPR (without claiming formal certification).

## Slide 14: Testing & Validation Results
- Automated tests covering SSRF guard, phishing/SCA detection, static PE executable inspection, and auth/hashing.

## Slide 15: Conclusion & Future Scope
- Modular, demonstrable platform with clear roadmap toward independent audit and production hardening.
