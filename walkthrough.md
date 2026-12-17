# Security Summary

**Reviewed Files**: 22
**Issues Resolved**: 5

### Issues Resolved
| Area | File | Line | What Was Happening | Impact | Status | How It Was Fixed |
|---|---|---|---|---|---|---|
| MFA Verification Oracle | `server.ts` | 383 | An endpoint returned the live 6-digit MFA code for any password-authenticated session before MFA was completed. | High | Fixed | Removed the unverified MFA preview endpoint so live 6-digit codes can never be queried after password login. |
| Missing Auth & Ownership Checks | `server.ts` | 530 | Scan deletion, history erasure, permission rules, allowlist/blocklist changes, alert updates, incidents, and global settings could be modified without signing in or verifying record ownership. | High | Fixed | Required valid user sign-in on all mutation routes and scoped reads, edits, settings, and history erasure strictly to the signed-in user's own ID. |
| IPv6-Mapped SSRF Bypass & TLS Rebinding | `server/security/ssrfGuard.ts` | 29 | Hex-encoded IPv4-mapped IPv6 (`::ffff:7f00:1`), NAT64, and 6to4 addresses bypassed private-network checks, and TLS handshakes re-resolved hostnames separately. | High | Fixed | Added full IPv6 hextet expansion to decode embedded IPv4 addresses and pinned TLS connections to the validated public IP address. |
| Admin Bootstrap Password Overwrite & Auth Brute-Force | `server.ts` | 305 | Admin bootstrap compared the passcode directly and allowed overwriting an existing user's password; login/MFA routes shared the general API rate limit. | Medium | Fixed | Used constant-time hash comparison for the bootstrap passcode, required existing password verification before promoting an existing email, and added a dedicated 12-request/15-minute auth rate limiter. |
| Sensitive File Exclusion in ZIP Export | `server/security/zipExporter.ts` | 6 | ZIP packaging only excluded `.env` by exact filename, risking inclusion of `.env.*` variants, key files, or runtime config files if created. | Low | Fixed | Expanded exclusions to skip all `.env*` files (except `.env.example`), database files, key/certificate extensions, and runtime configs. |

### Safeguards Verified
| Area | File | How It's Protected |
|---|---|---|
| API Keys & Secrets | `server/security/aiThreatEngine.ts` | Gemini, Safe Browsing, and VirusTotal keys are read strictly from `process.env` on the server and never sent to browser or extension code. |
| Database Queries | `server/db.ts` | All SQLite reads and writes use parameterized prepared statements (`?` placeholders) rather than string interpolation. |
| Password & Token Storage | `server/db.ts` | Passwords use salted `scrypt` hashes verified with `timingSafeEqual`; session tokens are hashed with SHA-256 on the server and kept only in JS memory on the client. |
| File Download Inspection | `server/security/downloadEngine.ts` | Uploaded samples are inspected statically via magic bytes and SHA-256 hashes in memory without ever executing the file. |
| Third-Party Dependencies | `package.json` | Audited 328 installed packages via `bun audit` with zero reported vulnerabilities. |

## PoC Verification

### 1. Unauthenticated Global History Erasure & Cross-User Tampering
#### Summary
| Field | Value |
|---|---|
| Issue Type | Missing Sign-In & Ownership Check |
| Impact | High |
| Affected File | `server.ts:555` |
| Test Scenario | Sending an unauthenticated `DELETE /api/privacy/history` or `PATCH /api/settings` request without an `Authorization: Bearer` header. |

#### How It Was Fixed
Added `requireAuth` middleware to every state-changing endpoint and added `WHERE user_id = ?` scoping to all user-owned deletes, updates, and personal settings writes.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | Unauthenticated `DELETE /api/privacy/history` arrives at `/api` router (`server.ts:182`) | `attachUser` finds no `Bearer` token; `req.authUser` stays `undefined` |
| 2 | Route invokes `requireAuth` middleware (`server.ts:115`) | Middleware sees `!req.authUser` and rejects with HTTP `401` |
| 3 | Authenticated user calls `DELETE /api/privacy/history` (`server.ts:555`) | Only rows matching `WHERE user_id = req.authUser.id` are deleted |

#### Conclusion
**Fix Verified** - Anonymous callers are blocked with HTTP 401, and signed-in users can only erase or modify their own records.

### 2. MFA Verification Code Oracle Bypass
#### Summary
| Field | Value |
|---|---|
| Issue Type | Multi-Factor Authentication Bypass |
| Impact | High |
| Affected File | `server.ts:383` |
| Test Scenario | Calling `POST /api/auth/mfa/refresh-preview` with a pre-MFA session token to obtain a valid 6-digit TOTP code. |

#### How It Was Fixed
Removed the `/api/auth/mfa/refresh-preview` route entirely so no API endpoint exposes live TOTP codes for active sessions.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | Attacker sends `POST /api/auth/mfa/refresh-preview` after password login | No matching API route exists in `server.ts` |
| 2 | Request falls through API router | No TOTP code is computed or returned |
| 3 | Subsequent access to `GET /api/admin/overview` hits `requireAdminMfa` (`server.ts:123`) | Rejects with HTTP `403` because `req.authUser.mfaVerified` is `false` |

#### Conclusion
**Fix Verified** - Admin MFA cannot be bypassed by querying a server preview endpoint.

### 3. Hex IPv4-Mapped IPv6 SSRF Bypass
#### Summary
| Field | Value |
|---|---|
| Issue Type | Server-Side Request Forgery (SSRF) Filter Bypass |
| Impact | High |
| Affected File | `server/security/ssrfGuard.ts:29` |
| Test Scenario | Submitting `http://[::ffff:7f00:1]/` (loopback) or `http://[::ffff:a9fe:a9fe]/latest/meta-data/` (cloud metadata) to `POST /api/scan`. |

#### How It Was Fixed
Replaced prefix-only IPv6 string checks with full 8-hextet IPv6 parsing (`expandIpv6ToHextets`) that decodes embedded IPv4 addresses in `::ffff:0:0/96`, `::/96`, NAT64 (`64:ff9b::/96`), and 6to4 (`2002::/16`) ranges and checks them against private/reserved IPv4 rules.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | `POST /api/scan` passes `http://[::ffff:a9fe:a9fe]/latest/meta-data/` to `validateOutboundUrl` (`server/security/ssrfGuard.ts:94`) | URL parses with hostname `[::ffff:a9fe:a9fe]` |
| 2 | `isPrivateOrReservedIp` expands hextets (`server/security/ssrfGuard.ts:68`) | Detects `::ffff:0:0/96` and reconstructs IPv4 `169.254.169.254` |
| 3 | `isPrivateOrReservedIpv4('169.254.169.254')` returns `true` (`server/security/ssrfGuard.ts:19`) | **Blocked with HTTP 400 before any network fetch** |

#### Conclusion
**Fix Verified** - Hex-encoded IPv4-mapped IPv6, NAT64, and 6to4 internal addresses are decoded and blocked before any outbound connection is attempted.
