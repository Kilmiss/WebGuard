# WEBGUARD REST API Documentation

Base URL: `http://localhost:3000/api`

## Authentication & RBAC
- `GET /api/auth/status` — Returns current session status and whether Admin claim is initialized.
- `POST /api/auth/register` — Register a standard user (`scrypt` salted password hash).
- `POST /api/auth/login` — Authenticate user; returns `Bearer` token or `mfaRequired: true`.
- `POST /api/auth/admin-bootstrap` — Claim or authenticate Admin role (requires `ADMIN_BOOTSTRAP_PASSCODE` if configured) and initializes 6-digit TOTP MFA.
- `POST /api/auth/mfa/verify` — Verify 6-digit TOTP MFA code for elevated session privileges.

## Security Scanning & Telemetry
- `POST /api/scan` — Body `{ url: string, includeAi?: boolean }`. Runs SSRF guard, URL/DNS/RDAP, TLS handshake, Dependency SCA/SBOM, Phishing, and AI Threat Insight. Rate-limited (25/min).
- `POST /api/scan/tls` — Body `{ host: string }`. Live SSL/TLS certificate & chain inspection.
- `POST /api/scan/download` — Body `{ filename, contentBase64, mimeType }`. Static magic-byte, extension, and SHA-256 hash analysis (never executes files).
- `GET /api/extension/check?url=...` — Lightweight verdict endpoint consumed by Chrome/Firefox extension.

## Permissions, Lists, Alerts & Privacy
- `GET /api/overview` — Aggregated scan metrics, risk distribution, and recent alerts.
- `GET /api/permissions` | `POST /api/permissions` | `DELETE /api/permissions/:id` — Manage `allow_once`, `temporary` (auto-expiring), `allow`, and `deny` policies.
- `GET /api/lists` | `POST /api/lists` | `DELETE /api/lists/:id` — Manage allowlist & blocklist domains.
- `GET /api/settings` | `PATCH /api/settings` — Emergency Protection Mode & privacy preferences.
- `DELETE /api/privacy/history` — Erase stored scan history, permission events, and download logs (DPDP/GDPR erasure).

## Governance, Admin & Export
- `GET /api/admin/overview` — Admin + MFA required. Returns health, RBAC users, audit logs, abuse reports, and aggregate counts (excludes raw private browsing URLs).
- `GET /api/export/project-zip` — Generates and downloads `webguard-complete-project.zip`.
