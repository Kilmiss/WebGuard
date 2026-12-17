import express, { type Request, type Response, type NextFunction } from 'express';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import dotenv from 'dotenv';
import { createServer as createViteServer } from 'vite';
import db, { hashPassword, verifyPassword, hashToken, logAudit } from './server/db.ts';
import { validateOutboundUrl } from './server/security/ssrfGuard.ts';
import { inspectTlsCertificate } from './server/security/tlsEngine.ts';
import { runFullWebsiteScan } from './server/security/scanOrchestrator.ts';
import { inspectDownloadedFile } from './server/security/downloadEngine.ts';
import { generateProjectZipBuffer } from './server/security/zipExporter.ts';

dotenv.config();

interface AuthUser {
  id: number;
  email: string;
  name: string;
  role: 'user' | 'analyst' | 'admin';
  mfaEnabled: boolean;
  mfaVerified: boolean;
  consentTelemetry: boolean;
  retentionDays: number;
}

interface AuthedRequest extends Request {
  authUser?: AuthUser;
}

// In-memory sliding-window rate limiter with bounded bucket eviction
const rateBuckets = new Map<string, number[]>();
function createRateLimiter(maxRequests: number, windowMs: number, bucketPrefix?: string) {
  return (req: Request, res: Response, next: NextFunction) => {
    const scope = bucketPrefix || (req.path.startsWith('/api/scan') ? 'scan' : 'api');
    const key = `${req.ip || 'local'}:${scope}`;
    const now = Date.now();
    if (rateBuckets.size > 5000) {
      for (const [k, timestamps] of rateBuckets.entries()) {
        if (timestamps.every((ts) => now - ts >= windowMs)) {
          rateBuckets.delete(k);
        }
      }
    }
    const history = (rateBuckets.get(key) ?? []).filter((ts) => now - ts < windowMs);
    if (history.length >= maxRequests) {
      res.setHeader('Retry-After', String(Math.ceil(windowMs / 1000)));
      res.status(429).json({ error: 'Rate limit exceeded. Please wait before submitting additional requests.' });
      return;
    }
    history.push(now);
    rateBuckets.set(key, history);
    next();
  };
}

function timingSafeCompare(a: string, b: string): boolean {
  const da = crypto.createHash('sha256').update(a).digest();
  const dbHash = crypto.createHash('sha256').update(b).digest();
  return crypto.timingSafeEqual(da, dbHash);
}

// RFC 6238 TOTP helper (30s step, 6 digits)
function computeTotp(secretHex: string, stepOffset = 0): string {
  const key = Buffer.from(secretHex, 'hex');
  const counter = Math.floor(Date.now() / 30000) + stepOffset;
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64BE(BigInt(counter));
  const hmac = crypto.createHmac('sha1', key).update(buf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const code = ((hmac[offset] & 0x7f) << 24) | ((hmac[offset + 1] & 0xff) << 16) | ((hmac[offset + 2] & 0xff) << 8) | (hmac[offset + 3] & 0xff);
  return String(code % 1000000).padStart(6, '0');
}

function verifyTotp(secretHex: string, submittedCode: string): boolean {
  const clean = submittedCode.trim();
  if (!/^\d{6}$/.test(clean)) return false;
  return [-1, 0, 1].some((offset) => computeTotp(secretHex, offset) === clean);
}

function attachUser(req: AuthedRequest, _res: Response, next: NextFunction) {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) {
    next();
    return;
  }
  const token = header.slice(7).trim();
  if (!token) {
    next();
    return;
  }
  const tokenDigest = hashToken(token);
  const row = db
    .prepare(
      `SELECT s.mfa_verified, s.expires_at, u.id, u.email, u.name, u.role, u.mfa_enabled, u.consent_telemetry, u.retention_days
       FROM sessions s
       JOIN users u ON u.id = s.user_id
       WHERE s.token_hash = ?`
    )
    .get(tokenDigest) as
    | {
        mfa_verified: number;
        expires_at: string;
        id: number;
        email: string;
        name: string;
        role: 'user' | 'analyst' | 'admin';
        mfa_enabled: number;
        consent_telemetry: number;
        retention_days: number;
      }
    | undefined;

  if (row && new Date(row.expires_at).getTime() > Date.now()) {
    req.authUser = {
      id: row.id,
      email: row.email,
      name: row.name,
      role: row.role,
      mfaEnabled: row.mfa_enabled === 1,
      mfaVerified: row.mfa_verified === 1,
      consentTelemetry: row.consent_telemetry === 1,
      retentionDays: row.retention_days,
    };
  }
  next();
}

function requireAuth(req: AuthedRequest, res: Response, next: NextFunction) {
  if (!req.authUser) {
    res.status(401).json({ error: 'Authentication required.' });
    return;
  }
  next();
}

function requireAdminMfa(req: AuthedRequest, res: Response, next: NextFunction) {
  if (!req.authUser) {
    res.status(401).json({ error: 'Administrator sign-in required.' });
    return;
  }
  if (req.authUser.role !== 'admin') {
    res.status(403).json({ error: 'Insufficient role privileges. Administrator role required.' });
    return;
  }
  if (!req.authUser.mfaVerified) {
    res.status(403).json({ error: 'Multi-factor authentication verification required for Admin Panel access.' });
    return;
  }
  next();
}

function issueSession(userId: number, mfaVerified: boolean): string {
  const rawToken = crypto.randomBytes(32).toString('hex');
  const tokenDigest = hashToken(rawToken);
  const now = new Date();
  const expires = new Date(now.getTime() + 12 * 3600 * 1000).toISOString();
  db.prepare(`INSERT INTO sessions (token_hash, user_id, mfa_verified, expires_at, created_at) VALUES (?, ?, ?, ?, ?)`).run(
    tokenDigest,
    userId,
    mfaVerified ? 1 : 0,
    expires,
    now.toISOString()
  );
  return rawToken;
}

function expirePermissions() {
  db.prepare(`DELETE FROM permission_policies WHERE expires_at IS NOT NULL AND expires_at <= ?`).run(new Date().toISOString());
}

const DOC_ALLOWLIST: Record<string, string> = {
  architecture: 'docs/ARCHITECTURE.md',
  api: 'docs/API_DOCS.md',
  compliance: 'docs/COMPLIANCE_PRIVACY.md',
  deployment: 'docs/DEPLOYMENT_GUIDE.md',
  report: 'docs/BTECH_PROJECT_REPORT.md',
  presentation: 'docs/PROJECT_PRESENTATION.md',
};

export async function createAppServer() {
  const app = express();
  app.set('trust proxy', 1);
  app.use(express.json({ limit: '4mb' }));

  // Security headers
  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    res.setHeader('Cross-Origin-Opener-Policy', 'same-origin-allow-popups');
    next();
  });

  app.use('/api', createRateLimiter(120, 60000));
  app.use('/api', attachUser);

  app.get('/api/health', (_req, res) => {
    res.json({ status: 'ok', service: 'webguard-api', timestamp: new Date().toISOString() });
  });

  const authLimiter = createRateLimiter(12, 15 * 60000, 'auth');

  // Auth routes
  app.get('/api/auth/status', (req: AuthedRequest, res) => {
    const adminRow = db.prepare(`SELECT COUNT(*) as c FROM users WHERE role = 'admin'`).get() as { c: number };
    const envPasscodeConfigured = Boolean(process.env.ADMIN_BOOTSTRAP_PASSCODE?.trim());
    res.json({
      authenticated: Boolean(req.authUser),
      user: req.authUser ?? null,
      adminClaimed: adminRow.c > 0,
      envPasscodeConfigured,
    });
  });

  app.post('/api/auth/register', authLimiter, (req, res) => {
    const { email, name, password, consentTelemetry } = req.body as {
      email?: string;
      name?: string;
      password?: string;
      consentTelemetry?: boolean;
    };
    if (!email || !name || !password || password.length < 8) {
      res.status(400).json({ error: 'Valid email, name, and password (minimum 8 characters) are required.' });
      return;
    }
    const cleanEmail = email.trim().toLowerCase();
    const existing = db.prepare(`SELECT id FROM users WHERE email = ?`).get(cleanEmail);
    if (existing) {
      res.status(409).json({ error: 'An account with this email already exists.' });
      return;
    }
    const info = db
      .prepare(
        `INSERT INTO users (email, name, password_hash, role, mfa_enabled, consent_telemetry, retention_days, created_at)
         VALUES (?, ?, ?, 'user', 0, ?, 30, ?)`
      )
      .run(cleanEmail, name.trim().slice(0, 80), hashPassword(password), consentTelemetry === false ? 0 : 1, new Date().toISOString());
    const userId = Number(info.lastInsertRowid);
    const token = issueSession(userId, true);
    logAudit(userId, 'user', 'USER_REGISTERED', 'user', String(userId), { consentTelemetry: consentTelemetry !== false });
    res.status(201).json({
      token,
      user: {
        id: userId,
        email: cleanEmail,
        name: name.trim(),
        role: 'user',
        mfaEnabled: false,
        mfaVerified: true,
        consentTelemetry: consentTelemetry !== false,
        retentionDays: 30,
      },
    });
  });

  app.post('/api/auth/login', authLimiter, (req, res) => {
    const { email, password, totpCode } = req.body as { email?: string; password?: string; totpCode?: string };
    if (!email || !password) {
      res.status(400).json({ error: 'Email and password are required.' });
      return;
    }
    const row = db
      .prepare(
        `SELECT id, email, name, password_hash, role, mfa_enabled, mfa_secret, consent_telemetry, retention_days
         FROM users WHERE email = ?`
      )
      .get(email.trim().toLowerCase()) as
      | {
          id: number;
          email: string;
          name: string;
          password_hash: string;
          role: 'user' | 'analyst' | 'admin';
          mfa_enabled: number;
          mfa_secret: string | null;
          consent_telemetry: number;
          retention_days: number;
        }
      | undefined;

    if (!row || !verifyPassword(password, row.password_hash)) {
      res.status(401).json({ error: 'Invalid email or password.' });
      return;
    }

    let mfaVerified = row.mfa_enabled === 0;
    if (row.mfa_enabled === 1 && row.mfa_secret) {
      if (!totpCode) {
        res.status(200).json({ mfaRequired: true, message: 'Enter your 6-digit authenticator code to complete sign-in.' });
        return;
      }
      if (!verifyTotp(row.mfa_secret, totpCode)) {
        res.status(401).json({ error: 'Invalid 6-digit MFA code.' });
        return;
      }
      mfaVerified = true;
    }

    const token = issueSession(row.id, mfaVerified);
    logAudit(row.id, row.role, 'USER_LOGIN', 'session', String(row.id), { mfaVerified });
    res.json({
      token,
      user: {
        id: row.id,
        email: row.email,
        name: row.name,
        role: row.role,
        mfaEnabled: row.mfa_enabled === 1,
        mfaVerified,
        consentTelemetry: row.consent_telemetry === 1,
        retentionDays: row.retention_days,
      },
    });
  });

  app.post('/api/auth/logout', (req: AuthedRequest, res) => {
    const header = req.headers.authorization;
    if (header?.startsWith('Bearer ')) {
      db.prepare(`DELETE FROM sessions WHERE token_hash = ?`).run(hashToken(header.slice(7).trim()));
    }
    res.json({ ok: true });
  });

  // First-run Admin claim or ADMIN_BOOTSTRAP_PASSCODE verification
  app.post('/api/auth/admin-bootstrap', authLimiter, (req, res) => {
    const { email, name, password, passcode } = req.body as {
      email?: string;
      name?: string;
      password?: string;
      passcode?: string;
    };

    const envPasscode = process.env.ADMIN_BOOTSTRAP_PASSCODE?.trim();
    const existingAdmin = db.prepare(`SELECT id FROM users WHERE role = 'admin' LIMIT 1`).get() as { id: number } | undefined;

    if (envPasscode) {
      if (!passcode || !timingSafeCompare(passcode, envPasscode)) {
        res.status(403).json({ error: 'Invalid administrator bootstrap passcode.' });
        return;
      }
    } else if (existingAdmin) {
      res.status(403).json({ error: 'Administrator account already claimed. Sign in with your admin credentials.' });
      return;
    }

    if (!email || !password || password.length < 10) {
      res.status(400).json({ error: 'Admin email and strong password (minimum 10 characters) are required.' });
      return;
    }

    const cleanEmail = email.trim().toLowerCase();
    const mfaSecret = crypto.randomBytes(20).toString('hex');
    const now = new Date().toISOString();

    const existingUser = db.prepare(`SELECT id, password_hash FROM users WHERE email = ?`).get(cleanEmail) as
      | { id: number; password_hash: string }
      | undefined;
    let adminId: number;
    if (existingUser) {
      if (!verifyPassword(password, existingUser.password_hash)) {
        res.status(403).json({ error: 'An account with this email already exists. Enter its current password or use a dedicated admin email.' });
        return;
      }
      db.prepare(`UPDATE users SET role = 'admin', mfa_enabled = 1, mfa_secret = ? WHERE id = ?`).run(mfaSecret, existingUser.id);
      adminId = existingUser.id;
    } else {
      const info = db
        .prepare(
          `INSERT INTO users (email, name, password_hash, role, mfa_enabled, mfa_secret, consent_telemetry, retention_days, created_at)
           VALUES (?, ?, ?, 'admin', 1, ?, 1, 90, ?)`
        )
        .run(cleanEmail, (name || 'Security Administrator').trim(), hashPassword(password), mfaSecret, now);
      adminId = Number(info.lastInsertRowid);
    }

    const token = issueSession(adminId, false);
    const initialEnrollmentCode = computeTotp(mfaSecret, 0);
    logAudit(adminId, 'admin', 'ADMIN_BOOTSTRAPPED', 'user', String(adminId), {});
    res.status(201).json({
      token,
      mfaSetupRequired: true,
      totpPreviewCode: initialEnrollmentCode,
      user: {
        id: adminId,
        email: cleanEmail,
        name: (name || 'Security Administrator').trim(),
        role: 'admin',
        mfaEnabled: true,
        mfaVerified: false,
        consentTelemetry: true,
        retentionDays: 90,
      },
    });
  });

  app.post('/api/auth/mfa/verify', authLimiter, requireAuth, (req: AuthedRequest, res) => {
    const { code } = req.body as { code?: string };
    const row = db.prepare(`SELECT mfa_secret FROM users WHERE id = ?`).get(req.authUser!.id) as { mfa_secret: string | null } | undefined;
    if (!row?.mfa_secret || !code || !verifyTotp(row.mfa_secret, code)) {
      res.status(401).json({ error: 'Invalid 6-digit MFA verification code.' });
      return;
    }
    const header = req.headers.authorization;
    if (header?.startsWith('Bearer ')) {
      db.prepare(`UPDATE sessions SET mfa_verified = 1 WHERE token_hash = ?`).run(hashToken(header.slice(7).trim()));
    }
    logAudit(req.authUser!.id, req.authUser!.role, 'MFA_VERIFIED', 'session', String(req.authUser!.id), {});
    res.json({ ok: true, mfaVerified: true });
  });

  // Primary Full Scan (Rate-limited 25/min)
  app.post('/api/scan', createRateLimiter(25, 60000), async (req: AuthedRequest, res) => {
    const { url, includeAi } = req.body as { url?: string; includeAi?: boolean };
    if (!url || typeof url !== 'string' || url.trim().length > 2048) {
      res.status(400).json({ error: 'A valid target URL (max 2048 characters) is required.' });
      return;
    }

    const scopeKey = req.authUser ? `user:${req.authUser.id}` : 'global';
    const userSettings = (db.prepare(`SELECT store_history FROM protection_settings WHERE scope_key = ?`).get(scopeKey) ??
      db.prepare(`SELECT store_history FROM protection_settings WHERE scope_key = 'global'`).get()) as
      | { store_history: number }
      | undefined;

    try {
      const report = await runFullWebsiteScan(url, {
        userId: req.authUser?.id ?? null,
        includeAi: includeAi !== false,
        storeHistory: userSettings ? userSettings.store_history === 1 : true,
      });
      res.json(report);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Scan failed.' });
    }
  });

  // Standalone TLS Check
  app.post('/api/scan/tls', createRateLimiter(30, 60000), async (req, res) => {
    const { host } = req.body as { host?: string };
    if (!host || typeof host !== 'string') {
      res.status(400).json({ error: 'Hostname or URL is required.' });
      return;
    }
    const check = await validateOutboundUrl(host);
    if (!check.safe || !check.parsedUrl) {
      res.status(400).json({ error: check.reason || 'Host failed SSRF safety check.' });
      return;
    }
    const tlsInfo = await inspectTlsCertificate(
      check.parsedUrl.hostname,
      check.parsedUrl.port ? Number(check.parsedUrl.port) : 443,
      check.resolvedIps[0]
    );
    res.json({ hostname: check.parsedUrl.hostname, tls: tlsInfo });
  });

  // Static Download File Inspector
  app.post('/api/scan/download', async (req: AuthedRequest, res) => {
    const { filename, contentBase64, mimeType } = req.body as {
      filename?: string;
      contentBase64?: string;
      mimeType?: string;
    };
    if (!filename || !contentBase64) {
      res.status(400).json({ error: 'Filename and file content are required for static inspection.' });
      return;
    }
    const buffer = Buffer.from(contentBase64, 'base64');
    if (buffer.byteLength > 2 * 1024 * 1024) {
      res.status(413).json({ error: 'Uploaded sample exceeds 2MB static inspection limit.' });
      return;
    }

    const result = await inspectDownloadedFile(filename.slice(0, 200), buffer, mimeType || 'application/octet-stream');
    db.prepare(
      `INSERT INTO download_scans (user_id, filename, file_size, sha256, mime_type, risk_level, findings_json, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(
      req.authUser?.id ?? null,
      result.filename,
      result.fileSize,
      result.sha256,
      result.declaredMime,
      result.riskLevel,
      JSON.stringify(result.findings),
      new Date().toISOString()
    );
    res.json(result);
  });

  app.get('/api/downloads', (req: AuthedRequest, res) => {
    const rows = req.authUser
      ? db.prepare(`SELECT * FROM download_scans WHERE user_id = ? ORDER BY id DESC LIMIT 30`).all(req.authUser.id)
      : db.prepare(`SELECT * FROM download_scans WHERE user_id IS NULL ORDER BY id DESC LIMIT 15`).all();
    res.json({ items: rows });
  });

  // Overview Metrics (Scoped to authenticated user or anonymous public session, never exposing other users' private URLs)
  app.get('/api/overview', (req: AuthedRequest, res) => {
    expirePermissions();
    const uid = req.authUser?.id ?? null;
    const scanWhere = uid !== null ? 'user_id = ?' : 'user_id IS NULL';
    const totalScans = (
      uid !== null
        ? db.prepare(`SELECT COUNT(*) as c FROM scan_reports WHERE user_id = ?`).get(uid)
        : db.prepare(`SELECT COUNT(*) as c FROM scan_reports WHERE user_id IS NULL`).get()
    ) as { c: number };
    const avgScoreRow = (
      uid !== null
        ? db.prepare(`SELECT AVG(security_score) as avgScore, AVG(latency_ms) as avgLatency FROM scan_reports WHERE user_id = ?`).get(uid)
        : db.prepare(`SELECT AVG(security_score) as avgScore, AVG(latency_ms) as avgLatency FROM scan_reports WHERE user_id IS NULL`).get()
    ) as { avgScore: number | null; avgLatency: number | null };
    const openAlerts = (
      uid !== null
        ? db.prepare(`SELECT COUNT(*) as c FROM security_alerts WHERE status = 'open' AND user_id = ?`).get(uid)
        : db.prepare(`SELECT COUNT(*) as c FROM security_alerts WHERE status = 'open' AND user_id IS NULL`).get()
    ) as { c: number };
    const activePerms = (
      uid !== null
        ? db.prepare(`SELECT COUNT(*) as c FROM permission_policies WHERE mode IN ('allow', 'temporary', 'allow_once') AND user_id = ?`).get(uid)
        : db.prepare(`SELECT COUNT(*) as c FROM permission_policies WHERE mode IN ('allow', 'temporary', 'allow_once') AND user_id IS NULL`).get()
    ) as { c: number };
    const blockedDomains = (
      uid !== null
        ? db.prepare(`SELECT COUNT(*) as c FROM domain_lists WHERE list_type = 'blocklist' AND user_id = ?`).get(uid)
        : db.prepare(`SELECT COUNT(*) as c FROM domain_lists WHERE list_type = 'blocklist' AND user_id IS NULL`).get()
    ) as { c: number };
    const intelCount = (db.prepare(`SELECT COUNT(*) as c FROM threat_intel_feeds WHERE active = 1`).get() as { c: number }).c;

    const classificationCounts = (
      uid !== null
        ? db.prepare(`SELECT classification, COUNT(*) as count FROM scan_reports WHERE user_id = ? GROUP BY classification`).all(uid)
        : db.prepare(`SELECT classification, COUNT(*) as count FROM scan_reports WHERE user_id IS NULL GROUP BY classification`).all()
    ) as Array<{ classification: string; count: number }>;

    const recentScans =
      uid !== null
        ? db
            .prepare(
              `SELECT id, url, hostname, security_score, classification, tls_valid, tls_protocol, latency_ms, created_at
               FROM scan_reports WHERE ${scanWhere} ORDER BY id DESC LIMIT 10`
            )
            .all(uid)
        : db
            .prepare(
              `SELECT id, url, hostname, security_score, classification, tls_valid, tls_protocol, latency_ms, created_at
               FROM scan_reports WHERE ${scanWhere} ORDER BY id DESC LIMIT 10`
            )
            .all();

    const recentAlerts =
      uid !== null
        ? db
            .prepare(`SELECT id, origin, severity, category, title, description, status, created_at FROM security_alerts WHERE user_id = ? ORDER BY id DESC LIMIT 8`)
            .all(uid)
        : db
            .prepare(`SELECT id, origin, severity, category, title, description, status, created_at FROM security_alerts WHERE user_id IS NULL ORDER BY id DESC LIMIT 8`)
            .all();

    const userScope = uid !== null ? `user:${uid}` : 'global';
    const settings =
      db.prepare(`SELECT * FROM protection_settings WHERE scope_key = ?`).get(userScope) ??
      db.prepare(`SELECT * FROM protection_settings WHERE scope_key = 'global'`).get();

    res.json({
      stats: {
        totalScans: totalScans.c,
        averageScore: avgScoreRow.avgScore !== null ? Math.round(avgScoreRow.avgScore) : null,
        averageLatencyMs: avgScoreRow.avgLatency !== null ? Math.round(avgScoreRow.avgLatency) : null,
        openAlerts: openAlerts.c,
        activePermissions: activePerms.c,
        blockedDomains: blockedDomains.c,
        threatIndicators: intelCount,
      },
      classificationCounts,
      recentScans,
      recentAlerts,
      settings,
    });
  });

  // Scan History & Privacy Deletion (User-owned)
  app.get('/api/scans', (req: AuthedRequest, res) => {
    const search = typeof req.query.q === 'string' ? req.query.q.trim().toLowerCase() : '';
    const uid = req.authUser?.id ?? null;
    const rows =
      uid !== null
        ? search
          ? db
              .prepare(`SELECT * FROM scan_reports WHERE user_id = ? AND (LOWER(url) LIKE ? OR LOWER(hostname) LIKE ?) ORDER BY id DESC LIMIT 100`)
              .all(uid, `%${search}%`, `%${search}%`)
          : db.prepare(`SELECT * FROM scan_reports WHERE user_id = ? ORDER BY id DESC LIMIT 100`).all(uid)
        : search
          ? db
              .prepare(`SELECT * FROM scan_reports WHERE user_id IS NULL AND (LOWER(url) LIKE ? OR LOWER(hostname) LIKE ?) ORDER BY id DESC LIMIT 50`)
              .all(`%${search}%`, `%${search}%`)
          : db.prepare(`SELECT * FROM scan_reports WHERE user_id IS NULL ORDER BY id DESC LIMIT 50`).all();
    res.json({ items: rows });
  });

  app.delete('/api/scans/:id', requireAuth, (req: AuthedRequest, res) => {
    const id = Number(req.params.id);
    if (!Number.isInteger(id)) {
      res.status(400).json({ error: 'Invalid scan ID.' });
      return;
    }
    const result = db.prepare(`DELETE FROM scan_reports WHERE id = ? AND user_id = ?`).run(id, req.authUser!.id);
    if (result.changes === 0) {
      res.status(404).json({ error: 'Scan record not found or not owned by your account.' });
      return;
    }
    res.json({ ok: true });
  });

  app.delete('/api/privacy/history', requireAuth, (req: AuthedRequest, res) => {
    const uid = req.authUser!.id;
    db.prepare(`DELETE FROM scan_reports WHERE user_id = ?`).run(uid);
    db.prepare(`DELETE FROM permission_events WHERE user_id = ?`).run(uid);
    db.prepare(`DELETE FROM download_scans WHERE user_id = ?`).run(uid);
    logAudit(uid, req.authUser!.role, 'PRIVACY_ERASURE', 'history', String(uid), {});
    res.json({ ok: true, message: 'Your browsing scan history, permission events, and download logs have been erased.' });
  });

  // Security Alerts (User-owned)
  app.get('/api/alerts', (req: AuthedRequest, res) => {
    const rows = req.authUser
      ? db.prepare(`SELECT * FROM security_alerts WHERE user_id = ? ORDER BY id DESC LIMIT 100`).all(req.authUser.id)
      : db.prepare(`SELECT * FROM security_alerts WHERE user_id IS NULL ORDER BY id DESC LIMIT 20`).all();
    res.json({ items: rows });
  });

  app.patch('/api/alerts/:id', requireAuth, (req: AuthedRequest, res) => {
    const id = Number(req.params.id);
    const { status } = req.body as { status?: string };
    if (!status || !['open', 'acknowledged', 'resolved'].includes(status)) {
      res.status(400).json({ error: 'Invalid alert status.' });
      return;
    }
    const result = db.prepare(`UPDATE security_alerts SET status = ? WHERE id = ? AND user_id = ?`).run(status, id, req.authUser!.id);
    if (result.changes === 0) {
      res.status(404).json({ error: 'Alert not found or not owned by your account.' });
      return;
    }
    res.json({ ok: true });
  });

  // Permission Manager (Authenticated & User-scoped)
  app.get('/api/permissions', (req: AuthedRequest, res) => {
    expirePermissions();
    const policies = req.authUser
      ? db.prepare(`SELECT * FROM permission_policies WHERE user_id = ? ORDER BY id DESC LIMIT 100`).all(req.authUser.id)
      : [];
    const events = req.authUser
      ? db.prepare(`SELECT * FROM permission_events WHERE user_id = ? ORDER BY id DESC LIMIT 100`).all(req.authUser.id)
      : [];
    res.json({ policies, events });
  });

  app.post('/api/permissions', requireAuth, (req: AuthedRequest, res) => {
    const { origin, permissionType, mode, durationMinutes, reason, unexpected } = req.body as {
      origin?: string;
      permissionType?: string;
      mode?: 'allow_once' | 'temporary' | 'allow' | 'deny';
      durationMinutes?: number;
      reason?: string;
      unexpected?: boolean;
    };
    if (!origin || !permissionType || !mode || !['allow_once', 'temporary', 'allow', 'deny'].includes(mode)) {
      res.status(400).json({ error: 'Valid origin, permissionType, and mode are required.' });
      return;
    }

    const uid = req.authUser!.id;
    const now = new Date();
    let expiresAt: string | null = null;
    if (mode === 'temporary') {
      const mins = Math.max(1, Math.min(1440, Number(durationMinutes) || 15));
      expiresAt = new Date(now.getTime() + mins * 60000).toISOString();
    } else if (mode === 'allow_once') {
      expiresAt = new Date(now.getTime() + 5 * 60000).toISOString();
    }

    db.prepare(`DELETE FROM permission_policies WHERE user_id = ? AND origin = ? AND permission_type = ?`).run(
      uid,
      origin.trim(),
      permissionType.trim()
    );
    const info = db
      .prepare(
        `INSERT INTO permission_policies (user_id, origin, permission_type, mode, expires_at, reason, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`
      )
      .run(uid, origin.trim(), permissionType.trim(), mode, expiresAt, reason || 'User policy decision', now.toISOString());

    db.prepare(
      `INSERT INTO permission_events (user_id, origin, permission_type, action, was_unexpected, created_at)
       VALUES (?, ?, ?, ?, ?, ?)`
    ).run(uid, origin.trim(), permissionType.trim(), mode, unexpected ? 1 : 0, now.toISOString());

    if (unexpected) {
      db.prepare(
        `INSERT INTO security_alerts (user_id, origin, severity, category, title, description, evidence_json, status, created_at)
         VALUES (?, ?, 'Medium', 'Permission Guard', ?, ?, ?, 'open', ?)`
      ).run(
        uid,
        origin.trim(),
        `Unexpected ${permissionType} request from ${origin.trim()}`,
        `Site requested "${permissionType}" without user initiation. Policy set to "${mode}".`,
        JSON.stringify({ permissionType, mode }),
        now.toISOString()
      );
    }

    res.status(201).json({ id: Number(info.lastInsertRowid), expiresAt });
  });

  app.delete('/api/permissions/:id', requireAuth, (req: AuthedRequest, res) => {
    const id = Number(req.params.id);
    const uid = req.authUser!.id;
    const existing = db
      .prepare(`SELECT origin, permission_type FROM permission_policies WHERE id = ? AND user_id = ?`)
      .get(id, uid) as { origin: string; permission_type: string } | undefined;
    if (!existing) {
      res.status(404).json({ error: 'Permission policy not found.' });
      return;
    }
    db.prepare(`DELETE FROM permission_policies WHERE id = ? AND user_id = ?`).run(id, uid);
    db.prepare(
      `INSERT INTO permission_events (user_id, origin, permission_type, action, was_unexpected, created_at) VALUES (?, ?, ?, 'revoked', 0, ?)`
    ).run(uid, existing.origin, existing.permission_type, new Date().toISOString());
    res.json({ ok: true });
  });

  // Allowlist & Blocklist (User-scoped)
  app.get('/api/lists', (req: AuthedRequest, res) => {
    const items = req.authUser
      ? db.prepare(`SELECT * FROM domain_lists WHERE user_id = ? ORDER BY id DESC`).all(req.authUser.id)
      : [];
    res.json({ items });
  });

  app.post('/api/lists', requireAuth, (req: AuthedRequest, res) => {
    const { domain, listType, reason } = req.body as { domain?: string; listType?: 'allowlist' | 'blocklist'; reason?: string };
    if (!domain || !listType || !['allowlist', 'blocklist'].includes(listType)) {
      res.status(400).json({ error: 'Domain and listType (allowlist or blocklist) are required.' });
      return;
    }
    const uid = req.authUser!.id;
    const cleanDomain = domain.trim().toLowerCase().replace(/^https?:\/\//, '').split('/')[0];
    db.prepare(`DELETE FROM domain_lists WHERE user_id = ? AND domain = ?`).run(uid, cleanDomain);
    const info = db
      .prepare(`INSERT INTO domain_lists (user_id, domain, list_type, reason, source, created_at) VALUES (?, ?, ?, ?, 'user', ?)`)
      .run(uid, cleanDomain, listType, reason || '', new Date().toISOString());
    res.status(201).json({ id: Number(info.lastInsertRowid), domain: cleanDomain, listType });
  });

  app.delete('/api/lists/:id', requireAuth, (req: AuthedRequest, res) => {
    const result = db.prepare(`DELETE FROM domain_lists WHERE id = ? AND user_id = ?`).run(Number(req.params.id), req.authUser!.id);
    if (result.changes === 0) {
      res.status(404).json({ error: 'List entry not found.' });
      return;
    }
    res.json({ ok: true });
  });

  // Settings & Emergency Protection Mode (Per-user scoped; global reserved for MFA-verified Admin)
  app.get('/api/settings', (req: AuthedRequest, res) => {
    const scopeKey = req.authUser ? `user:${req.authUser.id}` : 'global';
    const settings =
      db.prepare(`SELECT * FROM protection_settings WHERE scope_key = ?`).get(scopeKey) ??
      db.prepare(`SELECT * FROM protection_settings WHERE scope_key = 'global'`).get();
    res.json({ settings });
  });

  app.patch('/api/settings', requireAuth, (req: AuthedRequest, res) => {
    const body = req.body as Partial<{
      emergency_mode: boolean;
      protection_level: 'standard' | 'strict' | 'zero_trust';
      block_trackers: boolean;
      block_malicious_domains: boolean;
      strict_permissions: boolean;
      scan_downloads: boolean;
      store_history: boolean;
    }>;

    const scopeKey = `user:${req.authUser!.id}`;
    const current = (db.prepare(`SELECT * FROM protection_settings WHERE scope_key = ?`).get(scopeKey) ??
      db.prepare(`SELECT * FROM protection_settings WHERE scope_key = 'global'`).get()) as Record<string, unknown>;

    const updated = {
      emergency_mode: body.emergency_mode !== undefined ? (body.emergency_mode ? 1 : 0) : Number(current.emergency_mode),
      protection_level:
        body.protection_level && ['standard', 'strict', 'zero_trust'].includes(body.protection_level)
          ? body.protection_level
          : String(current.protection_level),
      block_trackers: body.block_trackers !== undefined ? (body.block_trackers ? 1 : 0) : Number(current.block_trackers),
      block_malicious_domains:
        body.block_malicious_domains !== undefined ? (body.block_malicious_domains ? 1 : 0) : Number(current.block_malicious_domains),
      strict_permissions:
        body.strict_permissions !== undefined ? (body.strict_permissions ? 1 : 0) : Number(current.strict_permissions),
      scan_downloads: body.scan_downloads !== undefined ? (body.scan_downloads ? 1 : 0) : Number(current.scan_downloads),
      store_history: body.store_history !== undefined ? (body.store_history ? 1 : 0) : Number(current.store_history),
      updated_at: new Date().toISOString(),
    };

    db.prepare(
      `INSERT INTO protection_settings (scope_key, emergency_mode, protection_level, block_trackers, block_malicious_domains, strict_permissions, scan_downloads, store_history, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(scope_key) DO UPDATE SET
         emergency_mode = excluded.emergency_mode,
         protection_level = excluded.protection_level,
         block_trackers = excluded.block_trackers,
         block_malicious_domains = excluded.block_malicious_domains,
         strict_permissions = excluded.strict_permissions,
         scan_downloads = excluded.scan_downloads,
         store_history = excluded.store_history,
         updated_at = excluded.updated_at`
    ).run(
      scopeKey,
      updated.emergency_mode,
      updated.protection_level,
      updated.block_trackers,
      updated.block_malicious_domains,
      updated.strict_permissions,
      updated.scan_downloads,
      updated.store_history,
      updated.updated_at
    );

    logAudit(req.authUser!.id, req.authUser!.role, 'SETTINGS_UPDATED', 'protection_settings', scopeKey, {
      emergencyMode: updated.emergency_mode === 1,
      protectionLevel: updated.protection_level,
    });
    res.json({ settings: updated });
  });

  // Incident Reports (Evidence preservation with explicit consent & user ownership)
  app.get('/api/incidents', requireAuth, (req: AuthedRequest, res) => {
    const items = db.prepare(`SELECT * FROM incident_reports WHERE user_id = ? ORDER BY id DESC LIMIT 50`).all(req.authUser!.id);
    res.json({ items });
  });

  app.post('/api/incidents', requireAuth, (req: AuthedRequest, res) => {
    const { title, origin, severity, summary, evidence, consentGiven } = req.body as {
      title?: string;
      origin?: string;
      severity?: string;
      summary?: string;
      evidence?: Record<string, unknown>;
      consentGiven?: boolean;
    };
    if (!title || !origin || !summary) {
      res.status(400).json({ error: 'Title, origin, and summary are required.' });
      return;
    }
    if (!consentGiven) {
      res.status(400).json({ error: 'Explicit user consent is required before preserving incident evidence.' });
      return;
    }
    const info = db
      .prepare(
        `INSERT INTO incident_reports (user_id, title, origin, severity, summary, evidence_json, consent_given, status, created_at)
         VALUES (?, ?, ?, ?, ?, ?, 1, 'open', ?)`
      )
      .run(
        req.authUser!.id,
        title.trim(),
        origin.trim(),
        severity || 'High',
        summary.trim(),
        JSON.stringify(evidence || {}),
        new Date().toISOString()
      );
    res.status(201).json({ id: Number(info.lastInsertRowid) });
  });

  // Abuse Reporting
  app.post('/api/abuse-reports', requireAuth, (req: AuthedRequest, res) => {
    const { targetUrl, category, description } = req.body as { targetUrl?: string; category?: string; description?: string };
    if (!targetUrl || !description) {
      res.status(400).json({ error: 'Target URL and description are required.' });
      return;
    }
    const info = db
      .prepare(
        `INSERT INTO abuse_reports (reporter_user_id, target_url, category, description, status, created_at)
         VALUES (?, ?, ?, ?, 'pending', ?)`
      )
      .run(req.authUser!.id, targetUrl.trim(), category || 'Phishing', description.trim(), new Date().toISOString());
    res.status(201).json({ id: Number(info.lastInsertRowid) });
  });

  // Threat Intel Feeds
  app.get('/api/threat-intel', (_req, res) => {
    const items = db.prepare(`SELECT * FROM threat_intel_feeds ORDER BY id DESC`).all();
    res.json({ items });
  });

  app.post('/api/threat-intel', requireAdminMfa, (req: AuthedRequest, res) => {
    const { indicator, indicatorType, threatType, source, confidence } = req.body as {
      indicator?: string;
      indicatorType?: 'domain' | 'url' | 'sha256';
      threatType?: string;
      source?: string;
      confidence?: number;
    };
    if (!indicator || !threatType) {
      res.status(400).json({ error: 'Indicator and threatType are required.' });
      return;
    }
    const now = new Date().toISOString();
    const info = db
      .prepare(
        `INSERT OR REPLACE INTO threat_intel_feeds (indicator, indicator_type, threat_type, source, confidence, active, updated_at)
         VALUES (?, ?, ?, ?, ?, 1, ?)`
      )
      .run(
        indicator.trim().toLowerCase(),
        indicatorType || 'domain',
        threatType.trim(),
        source || 'Admin Manual Entry',
        Math.max(1, Math.min(100, Number(confidence) || 90)),
        now
      );
    logAudit(req.authUser!.id, req.authUser!.role, 'INTEL_ADDED', 'threat_intel_feeds', indicator.trim(), {});
    res.status(201).json({ id: Number(info.lastInsertRowid) });
  });

  app.delete('/api/threat-intel/:id', requireAdminMfa, (req: AuthedRequest, res) => {
    db.prepare(`DELETE FROM threat_intel_feeds WHERE id = ?`).run(Number(req.params.id));
    logAudit(req.authUser!.id, req.authUser!.role, 'INTEL_DELETED', 'threat_intel_feeds', req.params.id, {});
    res.json({ ok: true });
  });

  // Admin Panel API (Strict RBAC + MFA, Privacy-Preserving: NO raw user browsing histories!)
  app.get('/api/admin/overview', requireAdminMfa, (_req, res) => {
    const users = db
      .prepare(`SELECT id, email, name, role, mfa_enabled, consent_telemetry, retention_days, created_at FROM users ORDER BY id DESC`)
      .all();
    const auditLogs = db.prepare(`SELECT * FROM audit_logs ORDER BY id DESC LIMIT 50`).all();
    const abuseReports = db.prepare(`SELECT * FROM abuse_reports ORDER BY id DESC LIMIT 50`).all();
    const aggregateCounts = db
      .prepare(`SELECT classification, COUNT(*) as count FROM scan_reports GROUP BY classification`)
      .all();
    const systemMetrics = {
      uptimeSeconds: Math.floor(process.uptime()),
      memoryRssMb: Math.round(process.memoryUsage().rss / (1024 * 1024)),
      nodeVersion: process.version,
      geminiConfigured: Boolean(process.env.GEMINI_API_KEY?.trim()),
      safeBrowsingConfigured: Boolean(process.env.GOOGLE_SAFE_BROWSING_API_KEY?.trim()),
      virusTotalConfigured: Boolean(process.env.VIRUSTOTAL_API_KEY?.trim()),
    };

    res.json({
      privacyGuarantee: 'Administrator telemetry excludes private user browsing URLs and personal scan histories.',
      users,
      auditLogs,
      abuseReports,
      aggregateCounts,
      systemMetrics,
    });
  });

  app.patch('/api/admin/users/:id/role', requireAdminMfa, (req: AuthedRequest, res) => {
    const targetId = Number(req.params.id);
    const { role } = req.body as { role?: string };
    if (!role || !['user', 'analyst', 'admin'].includes(role)) {
      res.status(400).json({ error: 'Invalid role.' });
      return;
    }
    db.prepare(`UPDATE users SET role = ? WHERE id = ?`).run(role, targetId);
    logAudit(req.authUser!.id, req.authUser!.role, 'ROLE_UPDATED', 'user', String(targetId), { newRole: role });
    res.json({ ok: true });
  });

  app.patch('/api/admin/abuse-reports/:id', requireAdminMfa, (req: AuthedRequest, res) => {
    const id = Number(req.params.id);
    const { status } = req.body as { status?: string };
    if (!status || !['pending', 'investigating', 'resolved', 'dismissed'].includes(status)) {
      res.status(400).json({ error: 'Invalid status.' });
      return;
    }
    db.prepare(`UPDATE abuse_reports SET status = ? WHERE id = ?`).run(status, id);
    logAudit(req.authUser!.id, req.authUser!.role, 'ABUSE_REPORT_UPDATED', 'abuse_reports', String(id), { status });
    res.json({ ok: true });
  });

  // Browser Extension Endpoint (User-scoped lists/settings + rate-limited)
  app.get('/api/extension/check', createRateLimiter(30, 60000, 'ext'), async (req: AuthedRequest, res) => {
    const targetUrl = typeof req.query.url === 'string' ? req.query.url : '';
    if (!targetUrl) {
      res.status(400).json({ error: 'Query parameter ?url= is required.' });
      return;
    }

    const ssrf = await validateOutboundUrl(targetUrl);
    if (!ssrf.safe || !ssrf.parsedUrl) {
      res.status(400).json({ error: ssrf.reason || 'Invalid or restricted URL.' });
      return;
    }

    const host = ssrf.parsedUrl.hostname.toLowerCase();
    const uid = req.authUser?.id ?? null;
    const listEntry = (
      uid !== null
        ? db.prepare(`SELECT list_type, reason FROM domain_lists WHERE domain = ? AND user_id = ?`).get(host, uid)
        : db.prepare(`SELECT list_type, reason FROM domain_lists WHERE domain = ? AND user_id IS NULL`).get(host)
    ) as { list_type: 'allowlist' | 'blocklist'; reason: string } | undefined;

    const scopeKey = uid !== null ? `user:${uid}` : 'global';
    const settings = (db.prepare(`SELECT emergency_mode, protection_level, block_trackers, store_history FROM protection_settings WHERE scope_key = ?`).get(scopeKey) ??
      db.prepare(`SELECT emergency_mode, protection_level, block_trackers, store_history FROM protection_settings WHERE scope_key = 'global'`).get()) as {
      emergency_mode: number;
      protection_level: string;
      block_trackers: number;
      store_history: number;
    };

    if (listEntry?.list_type === 'blocklist') {
      res.json({
        blocked: true,
        classification: 'Malicious',
        securityScore: 0,
        reason: listEntry.reason || 'Domain is on your WEBGUARD blocklist.',
        emergencyMode: settings.emergency_mode === 1,
      });
      return;
    }

    try {
      const report = await runFullWebsiteScan(targetUrl, {
        userId: uid,
        includeAi: false,
        storeHistory: settings.store_history === 1,
      });
      res.json({
        blocked: settings.emergency_mode === 1 && (report.classification === 'Malicious' || report.classification === 'High Risk'),
        allowlisted: listEntry?.list_type === 'allowlist',
        classification: report.classification,
        securityScore: report.securityScore,
        tlsValid: report.tls.valid,
        trackerCount: report.dependencies.trackers.length,
        vulnerableDepsCount: report.dependencies.dependencies.filter((d) => d.cveIds.length > 0).length,
        emergencyMode: settings.emergency_mode === 1,
        checks: report.checks,
      });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Extension check failed.' });
    }
  });

  // Documentation Viewer Endpoint (Allowlisted files only)
  app.get('/api/docs/:name', async (req, res) => {
    const relPath = DOC_ALLOWLIST[req.params.name];
    if (!relPath) {
      res.status(404).json({ error: 'Document not found.' });
      return;
    }
    const baseDir = path.resolve(process.cwd(), 'docs');
    const resolved = path.resolve(process.cwd(), relPath);
    if (!resolved.startsWith(baseDir + path.sep)) {
      res.status(403).json({ error: 'Access denied.' });
      return;
    }
    try {
      const content = await fs.readFile(resolved, 'utf8');
      res.json({ name: req.params.name, path: relPath, content });
    } catch {
      res.status(404).json({ error: 'Documentation file has not been generated yet.' });
    }
  });

  // Complete Project ZIP Export
  app.get('/api/export/project-zip', async (_req, res) => {
    try {
      const { buffer, fileCount } = await generateProjectZipBuffer();
      res.setHeader('Content-Type', 'application/zip');
      res.setHeader('Content-Disposition', 'attachment; filename="webguard-complete-project.zip"');
      res.setHeader('X-Webguard-File-Count', String(fileCount));
      res.send(buffer);
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'ZIP export failed.' });
    }
  });

  // Mount Vite middleware in development or serve built dist in production
  const isProd = process.env.NODE_ENV === 'production';
  if (!isProd) {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  return app;
}

const PORT = Number(process.env.PORT || 3000);
if (process.argv[1]?.endsWith('server.ts')) {
  createAppServer().then((app) => {
    app.listen(PORT, '0.0.0.0', () => {
      console.log(`WEBGUARD server listening on http://0.0.0.0:${PORT}`);
    });
  });
}
