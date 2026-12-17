import { useEffect, useState } from 'react';
import { Archive, FileDown, KeyRound, Lock, ShieldAlert, Trash2, UserCheck } from 'lucide-react';
import { apiFetch, exportSbomJson, exportScanReportCsv, exportScanReportPdf, setAuthToken } from '../lib/api';
import type { AuthUser, FullScanReport, ProtectionSettings, SectionId } from '../types/webguard';
import { ClassificationText } from './StatusIndicator';

interface GovernanceReportsProps {
  activeSection: SectionId;
  latestScan: FullScanReport | null;
  authUser: AuthUser | null;
  onAuthChange: (user: AuthUser | null) => void;
  onSettingsUpdated: () => void;
}

export function GovernanceReports({
  activeSection,
  latestScan,
  authUser,
  onAuthChange,
  onSettingsUpdated,
}: GovernanceReportsProps) {
  // History & Incident state
  const [scans, setScans] = useState<Array<{
    id: number;
    url: string;
    hostname: string;
    security_score: number;
    classification: string;
    latency_ms: number;
    created_at: string;
  }>>([]);
  const [historySearch, setHistorySearch] = useState('');
  const [incidents, setIncidents] = useState<Array<{ id: number; title: string; origin: string; severity: string; summary: string; created_at: string }>>([]);
  const [incTitle, setIncTitle] = useState('');
  const [incOrigin, setIncOrigin] = useState(latestScan?.hostname || '');
  const [incSummary, setIncSummary] = useState('');
  const [incConsent, setIncConsent] = useState(false);
  const [incMsg, setIncMsg] = useState<string | null>(null);

  // Docs viewer state
  const [selectedDoc, setSelectedDoc] = useState('report');
  const [docContent, setDocContent] = useState('');

  // Settings & Auth state
  const [settings, setSettings] = useState<ProtectionSettings | null>(null);
  const [authMode, setAuthMode] = useState<'login' | 'register' | 'admin'>('login');
  const [email, setEmail] = useState('');
  const [name, setName] = useState('');
  const [password, setPassword] = useState('');
  const [passcode, setPasscode] = useState('');
  const [totpCode, setTotpCode] = useState('');
  const [totpPreview, setTotpPreview] = useState<string | null>(null);
  const [mfaPending, setMfaPending] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);
  const [adminClaimed, setAdminClaimed] = useState(false);
  const [envPasscodeConfigured, setEnvPasscodeConfigured] = useState(false);
  const [privacyMsg, setPrivacyMsg] = useState<string | null>(null);

  // Admin panel state
  const [adminData, setAdminData] = useState<{
    privacyGuarantee: string;
    users: Array<{ id: number; email: string; name: string; role: string; mfa_enabled: number; created_at: string }>;
    auditLogs: Array<{ id: number; actor_role: string; action: string; target_type: string; created_at: string }>;
    abuseReports: Array<{ id: number; target_url: string; category: string; description: string; status: string }>;
    systemMetrics: {
      uptimeSeconds: number;
      memoryRssMb: number;
      nodeVersion: string;
      geminiConfigured: boolean;
      safeBrowsingConfigured: boolean;
      virusTotalConfigured: boolean;
    };
  } | null>(null);
  const [newIntelIndicator, setNewIntelIndicator] = useState('');
  const [newIntelThreat, setNewIntelThreat] = useState('Phishing');

  const loadHistory = async () => {
    const [scanRes, incRes] = await Promise.all([
      apiFetch<{ items: typeof scans }>(`/api/scans?q=${encodeURIComponent(historySearch)}`),
      apiFetch<{ items: typeof incidents }>('/api/incidents'),
    ]);
    setScans(scanRes.items);
    setIncidents(incRes.items);
  };

  useEffect(() => {
    if (activeSection === 'history') {
      loadHistory().catch(() => undefined);
    } else if (activeSection === 'reports') {
      apiFetch<{ content: string }>(`/api/docs/${selectedDoc}`)
        .then((r) => setDocContent(r.content))
        .catch(() => setDocContent('Document not available.'));
    } else if (activeSection === 'settings') {
      apiFetch<{ settings: ProtectionSettings }>('/api/settings').then((r) => setSettings(r.settings)).catch(() => undefined);
      apiFetch<{ adminClaimed: boolean; envPasscodeConfigured: boolean }>('/api/auth/status')
        .then((r) => {
          setAdminClaimed(r.adminClaimed);
          setEnvPasscodeConfigured(r.envPasscodeConfigured);
        })
        .catch(() => undefined);
    } else if (activeSection === 'admin') {
      apiFetch<{ adminClaimed: boolean; envPasscodeConfigured: boolean }>('/api/auth/status')
        .then((r) => {
          setAdminClaimed(r.adminClaimed);
          setEnvPasscodeConfigured(r.envPasscodeConfigured);
        })
        .catch(() => undefined);
      if (authUser?.role === 'admin' && authUser.mfaVerified) {
        apiFetch<NonNullable<typeof adminData>>('/api/admin/overview').then(setAdminData).catch(() => undefined);
      }
    }
  }, [activeSection, selectedDoc, authUser]);

  const handleSaveIncident = async (e: React.FormEvent) => {
    e.preventDefault();
    setIncMsg(null);
    try {
      await apiFetch('/api/incidents', {
        method: 'POST',
        body: JSON.stringify({
          title: incTitle,
          origin: incOrigin,
          severity: 'High',
          summary: incSummary,
          evidence: latestScan ? { score: latestScan.securityScore, url: latestScan.finalUrl } : {},
          consentGiven: incConsent,
        }),
      });
      setIncTitle('');
      setIncSummary('');
      setIncConsent(false);
      setIncMsg('Security incident report preserved with your explicit consent.');
      await loadHistory();
    } catch (err) {
      setIncMsg(err instanceof Error ? err.message : 'Unable to save incident');
    }
  };

  const handleToggleSetting = async (field: keyof ProtectionSettings, value: unknown) => {
    setPrivacyMsg(null);
    try {
      const payload = { [field]: value };
      const res = await apiFetch<{ settings: ProtectionSettings }>('/api/settings', {
        method: 'PATCH',
        body: JSON.stringify(payload),
      });
      setSettings(res.settings);
      onSettingsUpdated();
    } catch (err) {
      setPrivacyMsg(err instanceof Error ? err.message : 'Sign in below to save personal protection settings.');
    }
  };

  const handleEraseHistory = async () => {
    setPrivacyMsg(null);
    try {
      const res = await apiFetch<{ message: string }>('/api/privacy/history', { method: 'DELETE' });
      setPrivacyMsg(res.message);
      onSettingsUpdated();
    } catch (err) {
      setPrivacyMsg(err instanceof Error ? err.message : 'Sign in below to erase your personal scan history.');
    }
  };

  const handleAuthSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setAuthError(null);
    try {
      if (authMode === 'register') {
        const res = await apiFetch<{ token: string; user: AuthUser }>('/api/auth/register', {
          method: 'POST',
          body: JSON.stringify({ email, name, password, consentTelemetry: true }),
        });
        setAuthToken(res.token);
        onAuthChange(res.user);
      } else if (authMode === 'login') {
        const res = await apiFetch<{ token?: string; user?: AuthUser; mfaRequired?: boolean }>('/api/auth/login', {
          method: 'POST',
          body: JSON.stringify({ email, password, totpCode: totpCode || undefined }),
        });
        if (res.mfaRequired) {
          setMfaPending(true);
          return;
        }
        if (res.token && res.user) {
          setAuthToken(res.token);
          onAuthChange(res.user);
          setMfaPending(false);
        }
      } else {
        const res = await apiFetch<{ token: string; user: AuthUser; totpPreviewCode: string }>('/api/auth/admin-bootstrap', {
          method: 'POST',
          body: JSON.stringify({ email, name, password, passcode }),
        });
        setAuthToken(res.token);
        onAuthChange(res.user);
        setTotpPreview(res.totpPreviewCode);
      }
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : 'Authentication error');
    }
  };

  const handleVerifyMfa = async (e: React.FormEvent) => {
    e.preventDefault();
    setAuthError(null);
    try {
      await apiFetch('/api/auth/mfa/verify', {
        method: 'POST',
        body: JSON.stringify({ code: totpCode }),
      });
      if (authUser) {
        onAuthChange({ ...authUser, mfaVerified: true });
      }
      setTotpPreview(null);
      setTotpCode('');
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : 'MFA verification failed');
    }
  };

  if (activeSection === 'history') {
    return (
      <div className="space-y-6">
        <section className="bg-[#0D1629] border border-slate-800 rounded-lg overflow-hidden">
          <div className="p-6 border-b border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
            <h3 className="text-base font-semibold text-slate-100">Website Scan History</h3>
            <div className="flex gap-2">
              <input
                type="text"
                value={historySearch}
                onChange={(e) => setHistorySearch(e.target.value)}
                placeholder="Search hostname..."
                className="px-3 py-1.5 bg-[#070D1A] border border-slate-700 rounded-md text-xs text-slate-100"
              />
              <button
                onClick={loadHistory}
                className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-xs font-medium text-slate-100 rounded-md"
              >
                Search
              </button>
            </div>
          </div>
          {scans.length === 0 ? (
            <p className="p-6 text-sm text-slate-400">No scan records match your query.</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="bg-[#131F38] text-xs text-slate-400 border-b border-slate-800">
                    <th className="py-3 px-4 font-medium">Target</th>
                    <th className="py-3 px-4 font-medium">Score</th>
                    <th className="py-3 px-4 font-medium">Verdict</th>
                    <th className="py-3 px-4 font-medium">Latency</th>
                    <th className="py-3 px-4 font-medium">Timestamp</th>
                    <th className="py-3 px-4 font-medium text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80 text-xs">
                  {scans.map((s) => (
                    <tr key={s.id}>
                      <td className="py-3 px-4 font-mono text-slate-100 max-w-xs truncate">{s.url}</td>
                      <td className="py-3 px-4 font-mono tabular-nums text-slate-200">{s.security_score}/100</td>
                      <td className="py-3 px-4"><ClassificationText classification={s.classification} /></td>
                      <td className="py-3 px-4 font-mono tabular-nums text-slate-400">{s.latency_ms} ms</td>
                      <td className="py-3 px-4 font-mono text-slate-400">{s.created_at.slice(0, 19).replace('T', ' ')}</td>
                      <td className="py-3 px-4 text-right">
                        <button
                          onClick={async () => {
                            await apiFetch(`/api/scans/${s.id}`, { method: 'DELETE' });
                            loadHistory();
                          }}
                          className="text-slate-400 hover:text-rose-400"
                          aria-label="Delete scan entry"
                        >
                          <Trash2 className="w-4 h-4 inline" />
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <section className="bg-[#0D1629] border border-slate-800 rounded-lg p-6 space-y-4">
          <h3 className="text-base font-semibold text-slate-100">Security Incident Response & Consent-Based Evidence</h3>
          <form onSubmit={handleSaveIncident} className="grid grid-cols-1 md:grid-cols-2 gap-3">
            <input
              type="text"
              value={incTitle}
              onChange={(e) => setIncTitle(e.target.value)}
              placeholder="Incident title (e.g. Suspected Phishing Login Clone)"
              className="px-3 py-2 bg-[#070D1A] border border-slate-700 rounded-md text-xs text-slate-100"
            />
            <input
              type="text"
              value={incOrigin}
              onChange={(e) => setIncOrigin(e.target.value)}
              placeholder="Affected origin / domain"
              className="px-3 py-2 bg-[#070D1A] border border-slate-700 rounded-md text-xs text-slate-100 font-mono"
            />
            <textarea
              value={incSummary}
              onChange={(e) => setIncSummary(e.target.value)}
              placeholder="Observed suspicious activity and impact..."
              rows={2}
              className="md:col-span-2 px-3 py-2 bg-[#070D1A] border border-slate-700 rounded-md text-xs text-slate-100"
            />
            <label className="md:col-span-2 inline-flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
              <input
                type="checkbox"
                checked={incConsent}
                onChange={(e) => setIncConsent(e.target.checked)}
                className="rounded border-slate-600 bg-slate-900"
              />
              <span>I explicitly consent to preserving technical evidence for this security incident report.</span>
            </label>
            <div className="md:col-span-2 flex items-center gap-4">
              <button type="submit" className="px-4 py-2 bg-sky-500 hover:bg-sky-400 text-slate-950 text-xs font-semibold rounded-md">
                Preserve Incident Report
              </button>
              {incMsg && <span className="text-xs text-emerald-400">{incMsg}</span>}
            </div>
          </form>
          {incidents.length > 0 && (
            <div className="pt-4 border-t border-slate-800 divide-y divide-slate-800 text-xs">
              {incidents.map((inc) => (
                <div key={inc.id} className="py-2.5">
                  <div className="font-medium text-slate-100">{inc.title} · <span className="font-mono text-slate-400">{inc.origin}</span></div>
                  <div className="text-slate-400 mt-0.5">{inc.summary}</div>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>
    );
  }

  if (activeSection === 'reports') {
    return (
      <div className="space-y-6">
        <section className="bg-[#0D1629] border border-slate-800 rounded-lg p-6 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div>
            <h3 className="text-base font-semibold text-slate-100">Complete Source Code & Deliverables Archive</h3>
            <p className="text-xs text-slate-400 mt-1">
              Download the complete WEBGUARD ZIP archive containing React frontend, Express security backend, Chrome/Firefox extension, SQL migrations, tests, and B.Tech report.
            </p>
          </div>
          <div className="flex flex-wrap gap-2 shrink-0">
            <a
              href="/api/export/project-zip"
              download="webguard-complete-project.zip"
              className="px-4 py-2.5 bg-sky-500 hover:bg-sky-400 text-slate-950 text-xs font-semibold rounded-md inline-flex items-center gap-2 whitespace-nowrap"
            >
              <Archive className="w-4 h-4" />
              <span>Download Complete Project ZIP</span>
            </a>
            {latestScan && (
              <>
                <button
                  onClick={() => exportScanReportPdf(latestScan)}
                  className="px-3.5 py-2.5 bg-[#131F38] hover:bg-slate-800 border border-slate-700 text-xs font-medium text-slate-100 rounded-md inline-flex items-center gap-1.5"
                >
                  <FileDown className="w-3.5 h-3.5" />
                  <span>Trust Report PDF</span>
                </button>
                <button
                  onClick={() => exportScanReportCsv(latestScan)}
                  className="px-3.5 py-2.5 bg-[#131F38] hover:bg-slate-800 border border-slate-700 text-xs font-medium text-slate-100 rounded-md"
                >
                  Trust Report CSV
                </button>
                <button
                  onClick={() => exportSbomJson(latestScan)}
                  className="px-3.5 py-2.5 bg-[#131F38] hover:bg-slate-800 border border-slate-700 text-xs font-medium text-slate-100 rounded-md"
                >
                  CycloneDX SBOM
                </button>
              </>
            )}
          </div>
        </section>

        <section className="bg-[#0D1629] border border-slate-800 rounded-lg overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-800 flex flex-wrap gap-2">
            {[
              { id: 'report', label: 'B.Tech Project Report' },
              { id: 'presentation', label: '15-Slide Presentation' },
              { id: 'architecture', label: 'System Architecture' },
              { id: 'api', label: 'API Documentation' },
              { id: 'compliance', label: 'Privacy & Compliance' },
              { id: 'deployment', label: 'Deployment Guide' },
            ].map((docTab) => (
              <button
                key={docTab.id}
                onClick={() => setSelectedDoc(docTab.id)}
                className={`px-3 py-1.5 rounded-md text-xs font-medium transition-colors whitespace-nowrap ${
                  selectedDoc === docTab.id ? 'bg-sky-500 text-slate-950' : 'bg-[#131F38] text-slate-300 hover:text-slate-100'
                }`}
              >
                {docTab.label}
              </button>
            ))}
          </div>
          <pre className="p-6 text-xs text-slate-300 whitespace-pre-wrap leading-relaxed max-h-[540px] overflow-y-auto font-mono">
            {docContent}
          </pre>
        </section>
      </div>
    );
  }

  if (activeSection === 'settings') {
    return (
      <div className="space-y-6">
        <section className="bg-[#0D1629] border border-slate-800 rounded-lg p-6 space-y-5">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 border-b border-slate-800 pb-4">
            <div>
              <h3 className="text-base font-semibold text-slate-100 flex items-center gap-2">
                <ShieldAlert className="w-4 h-4 text-amber-400" />
                <span>Emergency Protection Mode & Privacy Controls</span>
              </h3>
              <p className="text-xs text-slate-400 mt-1">
                One-click high-security stance enforcing stricter permission defaults, tracker blocking, and download warnings.
              </p>
            </div>
            <button
              onClick={() => handleToggleSetting('emergency_mode', !(settings?.emergency_mode === 1))}
              className={`px-4 py-2 text-xs font-semibold rounded-md whitespace-nowrap transition-colors ${
                settings?.emergency_mode === 1
                  ? 'bg-rose-600 hover:bg-rose-500 text-white'
                  : 'bg-slate-800 hover:bg-slate-700 text-slate-100'
              }`}
            >
              {settings?.emergency_mode === 1 ? 'Disable Emergency Mode' : 'Enable Emergency Protection Mode'}
            </button>
          </div>

          {settings && (
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-sm">
              <label className="flex items-center justify-between p-3 bg-[#070D1A] border border-slate-800 rounded-md cursor-pointer">
                <span className="text-xs text-slate-200">Block Third-Party Trackers</span>
                <input
                  type="checkbox"
                  checked={settings.block_trackers === 1}
                  onChange={(e) => handleToggleSetting('block_trackers', e.target.checked)}
                />
              </label>
              <label className="flex items-center justify-between p-3 bg-[#070D1A] border border-slate-800 rounded-md cursor-pointer">
                <span className="text-xs text-slate-200">Strict Least-Privilege Permissions</span>
                <input
                  type="checkbox"
                  checked={settings.strict_permissions === 1}
                  onChange={(e) => handleToggleSetting('strict_permissions', e.target.checked)}
                />
              </label>
              <label className="flex items-center justify-between p-3 bg-[#070D1A] border border-slate-800 rounded-md cursor-pointer">
                <span className="text-xs text-slate-200">Scan Downloads Automatically</span>
                <input
                  type="checkbox"
                  checked={settings.scan_downloads === 1}
                  onChange={(e) => handleToggleSetting('scan_downloads', e.target.checked)}
                />
              </label>
              <label className="flex items-center justify-between p-3 bg-[#070D1A] border border-slate-800 rounded-md cursor-pointer">
                <span className="text-xs text-slate-200">Store Scan History Locally (Data Minimization Toggle)</span>
                <input
                  type="checkbox"
                  checked={settings.store_history === 1}
                  onChange={(e) => handleToggleSetting('store_history', e.target.checked)}
                />
              </label>
            </div>
          )}

          <div className="pt-4 border-t border-slate-800 flex flex-wrap items-center justify-between gap-4">
            <div className="text-xs text-slate-400">
              DPDP Act 2023 & GDPR Right to Erasure: permanently clear stored scan logs, permission history, and download inspections.
            </div>
            <button
              onClick={handleEraseHistory}
              className="px-4 py-2 bg-rose-950 hover:bg-rose-900 border border-rose-800 text-rose-200 text-xs font-semibold rounded-md"
            >
              Erase All My Browsing History
            </button>
          </div>
          {privacyMsg && <div className="text-xs text-emerald-400">{privacyMsg}</div>}
        </section>

        {/* User Account / Sign-in */}
        <section className="bg-[#0D1629] border border-slate-800 rounded-lg p-6 space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="text-base font-semibold text-slate-100 flex items-center gap-2">
              <UserCheck className="w-4 h-4 text-sky-400" />
              <span>Account & Session Security</span>
            </h3>
            {authUser && (
              <button
                onClick={async () => {
                  await apiFetch('/api/auth/logout', { method: 'POST' });
                  setAuthToken(null);
                  onAuthChange(null);
                }}
                className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-xs text-slate-200 rounded-md"
              >
                Sign Out ({authUser.email})
              </button>
            )}
          </div>

          {!authUser ? (
            <div className="space-y-4 max-w-md">
              <div className="flex gap-2">
                <button
                  onClick={() => setAuthMode('login')}
                  className={`px-3 py-1.5 text-xs font-medium rounded-md ${authMode === 'login' ? 'bg-sky-500 text-slate-950' : 'bg-[#131F38] text-slate-300'}`}
                >
                  Sign In
                </button>
                <button
                  onClick={() => setAuthMode('register')}
                  className={`px-3 py-1.5 text-xs font-medium rounded-md ${authMode === 'register' ? 'bg-sky-500 text-slate-950' : 'bg-[#131F38] text-slate-300'}`}
                >
                  Create Account
                </button>
                {(!adminClaimed || envPasscodeConfigured) && (
                  <button
                    onClick={() => setAuthMode('admin')}
                    className={`px-3 py-1.5 text-xs font-medium rounded-md ${authMode === 'admin' ? 'bg-sky-500 text-slate-950' : 'bg-[#131F38] text-slate-300'}`}
                  >
                    Claim Admin Access
                  </button>
                )}
              </div>

              <form onSubmit={handleAuthSubmit} className="space-y-3">
                {authMode !== 'login' && (
                  <input
                    type="text"
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                    placeholder="Full Name"
                    className="w-full px-3 py-2 bg-[#070D1A] border border-slate-700 rounded-md text-xs text-slate-100"
                  />
                )}
                <input
                  type="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="Email address"
                  required
                  className="w-full px-3 py-2 bg-[#070D1A] border border-slate-700 rounded-md text-xs text-slate-100"
                />
                <input
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder={authMode === 'admin' ? 'Admin password (min 10 chars)' : 'Password (min 8 chars)'}
                  required
                  className="w-full px-3 py-2 bg-[#070D1A] border border-slate-700 rounded-md text-xs text-slate-100"
                />
                {authMode === 'admin' && envPasscodeConfigured && (
                  <input
                    type="password"
                    value={passcode}
                    onChange={(e) => setPasscode(e.target.value)}
                    placeholder="ADMIN_BOOTSTRAP_PASSCODE"
                    required
                    className="w-full px-3 py-2 bg-[#070D1A] border border-slate-700 rounded-md text-xs text-slate-100"
                  />
                )}
                {mfaPending && (
                  <input
                    type="text"
                    value={totpCode}
                    onChange={(e) => setTotpCode(e.target.value)}
                    placeholder="6-digit MFA Code"
                    className="w-full px-3 py-2 bg-[#070D1A] border border-slate-700 rounded-md text-xs text-slate-100 font-mono"
                  />
                )}
                {authError && <div className="text-xs text-rose-400">{authError}</div>}
                <button type="submit" className="px-4 py-2 bg-sky-500 hover:bg-sky-400 text-slate-950 text-xs font-semibold rounded-md">
                  {authMode === 'register' ? 'Register' : authMode === 'admin' ? 'Setup Admin & MFA' : 'Sign In'}
                </button>
              </form>
            </div>
          ) : (
            <div className="text-xs text-slate-300 space-y-2">
              <div>Signed in as <strong className="text-slate-100">{authUser.name}</strong> ({authUser.email}) · Role: <span className="font-mono text-sky-400">{authUser.role}</span></div>
              {authUser.mfaEnabled && !authUser.mfaVerified && (
                <form onSubmit={handleVerifyMfa} className="mt-3 p-4 bg-[#070D1A] border border-slate-700 rounded-md max-w-sm space-y-3">
                  <div className="text-xs font-semibold text-amber-400 flex items-center gap-1.5">
                    <KeyRound className="w-4 h-4" />
                    <span>Complete 6-Digit MFA Verification</span>
                  </div>
                  {totpPreview && (
                    <div className="text-xs text-slate-300">
                      Authenticator current code: <span className="font-mono font-bold text-sky-400">{totpPreview}</span>
                    </div>
                  )}
                  <div className="flex gap-2">
                    <input
                      type="text"
                      value={totpCode}
                      onChange={(e) => setTotpCode(e.target.value)}
                      placeholder="000000"
                      className="flex-1 px-3 py-2 bg-[#0D1629] border border-slate-700 rounded-md text-xs font-mono text-slate-100"
                    />
                    <button type="submit" className="px-4 py-2 bg-sky-500 text-slate-950 text-xs font-semibold rounded-md">
                      Verify MFA
                    </button>
                  </div>
                  {authError && <div className="text-xs text-rose-400">{authError}</div>}
                </form>
              )}
            </div>
          )}
        </section>
      </div>
    );
  }

  // Admin Panel
  if (!authUser || authUser.role !== 'admin' || !authUser.mfaVerified) {
    return (
      <section className="bg-[#0D1629] border border-slate-800 rounded-lg p-8 max-w-xl space-y-4">
        <div className="flex items-center gap-2 text-base font-semibold text-slate-100">
          <Lock className="w-5 h-5 text-amber-400" />
          <span>Administrator MFA Gate Required</span>
        </div>
        <p className="text-xs text-slate-400 leading-relaxed">
          The Admin Console enforces Role-Based Access Control (RBAC) and 6-digit TOTP Multi-Factor Authentication. Administrators do not have unrestricted access to private user browsing URLs.
        </p>

        {!authUser ? (
          <form
            onSubmit={async (e) => {
              e.preventDefault();
              setAuthError(null);
              try {
                if (!adminClaimed || envPasscodeConfigured) {
                  const res = await apiFetch<{ token: string; user: AuthUser; totpPreviewCode: string }>('/api/auth/admin-bootstrap', {
                    method: 'POST',
                    body: JSON.stringify({ email, name: name || 'Admin', password, passcode }),
                  });
                  setAuthToken(res.token);
                  onAuthChange(res.user);
                  setTotpPreview(res.totpPreviewCode);
                } else {
                  const res = await apiFetch<{ token?: string; user?: AuthUser; mfaRequired?: boolean }>('/api/auth/login', {
                    method: 'POST',
                    body: JSON.stringify({ email, password, totpCode: totpCode || undefined }),
                  });
                  if (res.mfaRequired) {
                    setMfaPending(true);
                    return;
                  }
                  if (res.token && res.user) {
                    setAuthToken(res.token);
                    onAuthChange(res.user);
                  }
                }
              } catch (err) {
                setAuthError(err instanceof Error ? err.message : 'Admin authentication failed');
              }
            }}
            className="space-y-3"
          >
            {(!adminClaimed || envPasscodeConfigured) && (
              <div className="text-xs text-sky-400">First-run Admin Setup: register your administrator credentials to initialize TOTP MFA.</div>
            )}
            <input
              type="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="Admin email"
              required
              className="w-full px-3 py-2 bg-[#070D1A] border border-slate-700 rounded-md text-xs text-slate-100"
            />
            <input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Strong password (min 10 chars)"
              required
              className="w-full px-3 py-2 bg-[#070D1A] border border-slate-700 rounded-md text-xs text-slate-100"
            />
            {envPasscodeConfigured && (
              <input
                type="password"
                value={passcode}
                onChange={(e) => setPasscode(e.target.value)}
                placeholder="ADMIN_BOOTSTRAP_PASSCODE"
                required
                className="w-full px-3 py-2 bg-[#070D1A] border border-slate-700 rounded-md text-xs text-slate-100"
              />
            )}
            {mfaPending && (
              <input
                type="text"
                value={totpCode}
                onChange={(e) => setTotpCode(e.target.value)}
                placeholder="6-digit MFA Code"
                className="w-full px-3 py-2 bg-[#070D1A] border border-slate-700 rounded-md text-xs text-slate-100 font-mono"
              />
            )}
            {authError && <div className="text-xs text-rose-400">{authError}</div>}
            <button type="submit" className="px-4 py-2 bg-sky-500 hover:bg-sky-400 text-slate-950 text-xs font-semibold rounded-md">
              {!adminClaimed || envPasscodeConfigured ? 'Claim Admin & Generate MFA' : 'Sign In as Admin'}
            </button>
          </form>
        ) : (
          <form onSubmit={handleVerifyMfa} className="space-y-3">
            {totpPreview && (
              <div className="p-3 bg-[#131F38] border border-slate-700 rounded-md text-xs text-slate-200">
                Authenticator TOTP Code: <span className="font-mono font-bold text-sky-400">{totpPreview}</span>
              </div>
            )}
            <div className="flex gap-2">
              <input
                type="text"
                value={totpCode}
                onChange={(e) => setTotpCode(e.target.value)}
                placeholder="Enter 6-digit MFA code"
                className="flex-1 px-3 py-2 bg-[#070D1A] border border-slate-700 rounded-md text-xs font-mono text-slate-100"
              />
              <button type="submit" className="px-4 py-2 bg-sky-500 text-slate-950 text-xs font-semibold rounded-md">
                Unlock Admin Console
              </button>
            </div>
            {authError && <div className="text-xs text-rose-400">{authError}</div>}
          </form>
        )}
      </section>
    );
  }

  return (
    <div className="space-y-6">
      <div className="p-4 bg-[#0D1629] border border-slate-800 rounded-lg text-xs text-slate-300">
        <strong className="text-slate-100">Privacy Isolation Enforced:</strong> {adminData?.privacyGuarantee}
      </div>

      {adminData && (
        <>
          <section className="grid grid-cols-1 sm:grid-cols-4 gap-4">
            <div className="bg-[#0D1629] border border-slate-800 rounded-lg p-4">
              <div className="text-xs text-slate-400">Server Uptime</div>
              <div className="mt-1 text-lg font-mono font-semibold text-slate-100">{adminData.systemMetrics.uptimeSeconds}s</div>
            </div>
            <div className="bg-[#0D1629] border border-slate-800 rounded-lg p-4">
              <div className="text-xs text-slate-400">Process RSS Memory</div>
              <div className="mt-1 text-lg font-mono font-semibold text-slate-100">{adminData.systemMetrics.memoryRssMb} MB</div>
            </div>
            <div className="bg-[#0D1629] border border-slate-800 rounded-lg p-4">
              <div className="text-xs text-slate-400">Gemini AI Threat Engine</div>
              <div className="mt-1 text-sm font-medium text-slate-100">{adminData.systemMetrics.geminiConfigured ? 'Configured' : 'Unavailable'}</div>
            </div>
            <div className="bg-[#0D1629] border border-slate-800 rounded-lg p-4">
              <div className="text-xs text-slate-400">GSB / VirusTotal Keys</div>
              <div className="mt-1 text-sm font-medium text-slate-100">
                {adminData.systemMetrics.safeBrowsingConfigured ? 'GSB On' : 'GSB Off'} · {adminData.systemMetrics.virusTotalConfigured ? 'VT On' : 'VT Off'}
              </div>
            </div>
          </section>

          <section className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div className="bg-[#0D1629] border border-slate-800 rounded-lg p-6 space-y-4">
              <h3 className="text-sm font-semibold text-slate-100">Threat Intelligence Database Management</h3>
              <form
                onSubmit={async (e) => {
                  e.preventDefault();
                  if (!newIntelIndicator.trim()) return;
                  await apiFetch('/api/threat-intel', {
                    method: 'POST',
                    body: JSON.stringify({ indicator: newIntelIndicator.trim(), indicatorType: 'domain', threatType: newIntelThreat }),
                  });
                  setNewIntelIndicator('');
                  const refreshed = await apiFetch<NonNullable<typeof adminData>>('/api/admin/overview');
                  setAdminData(refreshed);
                }}
                className="flex gap-2"
              >
                <input
                  type="text"
                  value={newIntelIndicator}
                  onChange={(e) => setNewIntelIndicator(e.target.value)}
                  placeholder="malicious-domain.example"
                  className="flex-1 px-3 py-2 bg-[#070D1A] border border-slate-700 rounded-md text-xs font-mono text-slate-100"
                />
                <input
                  type="text"
                  value={newIntelThreat}
                  onChange={(e) => setNewIntelThreat(e.target.value)}
                  placeholder="Threat Type"
                  className="w-32 px-3 py-2 bg-[#070D1A] border border-slate-700 rounded-md text-xs text-slate-100"
                />
                <button type="submit" className="px-3 py-2 bg-sky-500 text-slate-950 text-xs font-semibold rounded-md whitespace-nowrap">
                  Add IOC
                </button>
              </form>

              <h4 className="text-xs font-semibold text-slate-400 pt-2">Registered Users & RBAC Roles</h4>
              <div className="divide-y divide-slate-800 text-xs">
                {adminData.users.map((u) => (
                  <div key={u.id} className="py-2 flex items-center justify-between gap-2">
                    <div>
                      <div className="text-slate-100">{u.name}</div>
                      <div className="text-slate-400 font-mono">{u.email}</div>
                    </div>
                    <select
                      value={u.role}
                      onChange={async (e) => {
                        await apiFetch(`/api/admin/users/${u.id}/role`, {
                          method: 'PATCH',
                          body: JSON.stringify({ role: e.target.value }),
                        });
                        const refreshed = await apiFetch<NonNullable<typeof adminData>>('/api/admin/overview');
                        setAdminData(refreshed);
                      }}
                      className="px-2 py-1 bg-[#070D1A] border border-slate-700 rounded text-xs text-slate-200"
                    >
                      <option value="user">user</option>
                      <option value="analyst">analyst</option>
                      <option value="admin">admin</option>
                    </select>
                  </div>
                ))}
              </div>
            </div>

            <div className="bg-[#0D1629] border border-slate-800 rounded-lg p-6 space-y-3">
              <h3 className="text-sm font-semibold text-slate-100">System Audit Logs</h3>
              <div className="divide-y divide-slate-800 max-h-80 overflow-y-auto text-xs">
                {adminData.auditLogs.map((log) => (
                  <div key={log.id} className="py-2 flex justify-between gap-3">
                    <div>
                      <span className="font-mono text-sky-400">{log.action}</span>
                      <span className="text-slate-400"> · {log.actor_role} · {log.target_type}</span>
                    </div>
                    <span className="font-mono text-slate-500">{log.created_at.slice(0, 19).replace('T', ' ')}</span>
                  </div>
                ))}
              </div>
            </div>
          </section>
        </>
      )}
    </div>
  );
}
