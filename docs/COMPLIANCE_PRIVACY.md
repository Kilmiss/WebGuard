# WEBGUARD Security, Privacy & Compliance Alignment

> **Important Disclaimer**: Alignment with cybersecurity frameworks and privacy legislation does **not** constitute official government certification, STQC approval, or independent audit accreditation. Formal recognition requires independent third-party assessment.

## 1. Regulatory & Standard Alignment Matrix
- **OWASP Top 10 & ASVS / API Security Top 10**:
  - Parameterized SQL queries (`node:sqlite` prepared statements) prevent SQL injection.
  - SSRF protection blocks loopback, RFC1918, and cloud metadata IPs before outbound fetches.
  - Sliding-window rate limiting mitigates brute-force and scan-flood abuse.
  - Secure `scrypt` password hashing with per-user salts and constant-time comparison.
  - Role-Based Access Control (RBAC) + TOTP Multi-Factor Authentication (MFA) for Admin endpoints.
- **NIST CSF 2.0 (Govern, Identify, Protect, Detect, Respond, Recover)**:
  - *Identify*: Dependency SBOM (CycloneDX) & asset/tracker visibility.
  - *Protect*: Temporary/one-time permissions, Emergency Protection Mode, allowlist/blocklist.
  - *Detect*: URL intelligence, TLS validation, phishing & download inspection.
  - *Respond*: Automated alerts, consent-based Incident Report evidence preservation.
- **ISO/IEC 27001 & 27701 / India DPDP Act 2023 / GDPR**:
  - Data minimization: scan storage can be disabled globally (`store_history = false`).
  - Explicit user consent required for telemetry and incident evidence preservation.
  - Right to Erasure: one-click `DELETE /api/privacy/history` wipes stored scan logs.
  - Privacy isolation: Administrators cannot inspect individual users' raw browsing URLs.
- **CERT-In Directions Alignment**:
  - UTC ISO-8601 synchronized timestamps on all audit logs, alerts, and incident records.

## 2. Privacy Policy Summary
WEBGUARD processes target URLs solely to perform requested security checks. No API keys are exposed to client or extension bundles. Temporary permissions expire automatically. Users may delete stored history at any time.

## 3. Responsible Vulnerability Disclosure
Security researchers discovering issues in WEBGUARD deployments should report findings with reproduction steps and impact scope via the Abuse & Incident reporting channels without exploiting user data.
