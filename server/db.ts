import { DatabaseSync } from 'node:sqlite';
import crypto from 'node:crypto';
import path from 'node:path';

const DB_PATH = path.resolve(process.cwd(), 'webguard.db');
const db = new DatabaseSync(DB_PATH);

db.exec(`
  PRAGMA journal_mode = WAL;
  PRAGMA foreign_keys = ON;

  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT UNIQUE NOT NULL,
    name TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'user',
    mfa_enabled INTEGER NOT NULL DEFAULT 0,
    mfa_secret TEXT,
    consent_telemetry INTEGER NOT NULL DEFAULT 1,
    retention_days INTEGER NOT NULL DEFAULT 30,
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    mfa_verified INTEGER NOT NULL DEFAULT 0,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS scan_reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    url TEXT NOT NULL,
    hostname TEXT NOT NULL,
    security_score INTEGER NOT NULL,
    classification TEXT NOT NULL,
    tls_valid INTEGER NOT NULL,
    tls_issuer TEXT,
    tls_protocol TEXT,
    tls_days_remaining INTEGER,
    checks_json TEXT NOT NULL,
    dependencies_json TEXT NOT NULL,
    trackers_json TEXT NOT NULL,
    headers_json TEXT NOT NULL,
    ai_explanation TEXT,
    latency_ms INTEGER NOT NULL,
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS permission_policies (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    origin TEXT NOT NULL,
    permission_type TEXT NOT NULL,
    mode TEXT NOT NULL,
    expires_at TEXT,
    reason TEXT,
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS permission_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    origin TEXT NOT NULL,
    permission_type TEXT NOT NULL,
    action TEXT NOT NULL,
    was_unexpected INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS security_alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    origin TEXT NOT NULL,
    severity TEXT NOT NULL,
    category TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    evidence_json TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS domain_lists (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    domain TEXT NOT NULL,
    list_type TEXT NOT NULL,
    reason TEXT,
    source TEXT NOT NULL DEFAULT 'user',
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS download_scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    filename TEXT NOT NULL,
    file_size INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    mime_type TEXT,
    risk_level TEXT NOT NULL,
    findings_json TEXT NOT NULL,
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS threat_intel_feeds (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    indicator TEXT UNIQUE NOT NULL,
    indicator_type TEXT NOT NULL,
    threat_type TEXT NOT NULL,
    source TEXT NOT NULL,
    confidence INTEGER NOT NULL DEFAULT 85,
    active INTEGER NOT NULL DEFAULT 1,
    updated_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_user_id INTEGER,
    actor_role TEXT NOT NULL,
    action TEXT NOT NULL,
    target_type TEXT NOT NULL,
    target_id TEXT,
    metadata_json TEXT NOT NULL,
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS protection_settings (
    scope_key TEXT PRIMARY KEY,
    emergency_mode INTEGER NOT NULL DEFAULT 0,
    protection_level TEXT NOT NULL DEFAULT 'standard',
    block_trackers INTEGER NOT NULL DEFAULT 1,
    block_malicious_domains INTEGER NOT NULL DEFAULT 1,
    strict_permissions INTEGER NOT NULL DEFAULT 1,
    scan_downloads INTEGER NOT NULL DEFAULT 1,
    store_history INTEGER NOT NULL DEFAULT 1,
    updated_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS incident_reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    title TEXT NOT NULL,
    origin TEXT NOT NULL,
    severity TEXT NOT NULL,
    summary TEXT NOT NULL,
    evidence_json TEXT NOT NULL,
    consent_given INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL DEFAULT 'open',
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS abuse_reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    reporter_user_id INTEGER,
    target_url TEXT NOT NULL,
    category TEXT NOT NULL,
    description TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    created_at TEXT NOT NULL
  );
`);

function seedInitialData(): void {
  const now = new Date().toISOString();

  const intelCount = db.prepare('SELECT COUNT(*) as c FROM threat_intel_feeds').get() as { c: number };
  if (intelCount.c === 0) {
    const insertIntel = db.prepare(
      `INSERT OR IGNORE INTO threat_intel_feeds (indicator, indicator_type, threat_type, source, confidence, active, updated_at)
       VALUES (?, ?, ?, ?, ?, 1, ?)`
    );
    const seedIndicators: Array<[string, string, string, string, number]> = [
      ['paypa1-secure-verify.example', 'domain', 'Phishing / Brand Impersonation', 'WEBGUARD Community Feed', 98],
      ['sbi-kyc-update-alert.example', 'domain', 'Credential Harvesting', 'CERT-In Advisory Pattern', 96],
      ['micr0soft-auth-login.example', 'domain', 'Typosquatting Login Spoof', 'PhishTank Pattern', 95],
      ['testsafebrowsing.appspot.com', 'domain', 'Test Malware / Phishing Indicator', 'Google Safe Browsing Test', 90],
      ['malware.testing.google.test', 'domain', 'Test Malware Indicator', 'Google Safe Browsing Test', 95],
      ['eicar-test-signature', 'sha256', 'EICAR Test Signature', 'AV Standard Test', 100],
      ['275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f', 'sha256', 'EICAR Standard Anti-Virus Test File', 'EICAR Reference', 100],
    ];
    for (const [ind, type, threat, src, conf] of seedIndicators) {
      insertIntel.run(ind, type, threat, src, conf, now);
    }
  }

  const settingsCount = db.prepare('SELECT COUNT(*) as c FROM protection_settings WHERE scope_key = ?').get('global') as { c: number };
  if (settingsCount.c === 0) {
    db.prepare(
      `INSERT INTO protection_settings (scope_key, emergency_mode, protection_level, block_trackers, block_malicious_domains, strict_permissions, scan_downloads, store_history, updated_at)
       VALUES ('global', 0, 'standard', 1, 1, 1, 1, 1, ?)`
    ).run(now);
  }
}

seedInitialData();

export function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

export function verifyPassword(password: string, stored: string): boolean {
  const parts = stored.split(':');
  if (parts.length !== 2) return false;
  const [salt, hashHex] = parts;
  const derived = crypto.scryptSync(password, salt, 64);
  const storedBuf = Buffer.from(hashHex, 'hex');
  if (derived.length !== storedBuf.length) return false;
  return crypto.timingSafeEqual(derived, storedBuf);
}

export function hashToken(token: string): string {
  return crypto.createHash('sha256').update(token).digest('hex');
}

export function logAudit(
  actorUserId: number | null,
  actorRole: string,
  action: string,
  targetType: string,
  targetId: string | null,
  metadata: Record<string, unknown> = {}
): void {
  db.prepare(
    `INSERT INTO audit_logs (actor_user_id, actor_role, action, target_type, target_id, metadata_json, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?)`
  ).run(actorUserId, actorRole, action, targetType, targetId, JSON.stringify(metadata), new Date().toISOString());
}

export default db;
