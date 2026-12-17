import { useEffect, useState } from 'react';
import { Clock, FileWarning, Puzzle, Shield, Trash2, Upload } from 'lucide-react';
import { apiFetch } from '../lib/api';
import type { FullScanReport, SectionId } from '../types/webguard';

interface ProtectionControlsProps {
  activeSection: SectionId;
  latestScan: FullScanReport | null;
}

const PERMISSION_TYPES = [
  'Camera',
  'Microphone',
  'Location',
  'Notifications',
  'Clipboard',
  'File Downloads',
  'Pop-ups',
  'Background Activity',
  'Automatic Redirects',
  'Cross-Site Tracking',
  'Storage Access',
];

export function ProtectionControls({ activeSection, latestScan }: ProtectionControlsProps) {
  // Permission Manager state
  const [policies, setPolicies] = useState<Array<{
    id: number;
    origin: string;
    permission_type: string;
    mode: string;
    expires_at: string | null;
    reason: string;
    created_at: string;
  }>>([]);
  const [permEvents, setPermEvents] = useState<Array<{
    id: number;
    origin: string;
    permission_type: string;
    action: string;
    was_unexpected: number;
    created_at: string;
  }>>([]);
  const [originInput, setOriginInput] = useState('https://meet.example.com');
  const [permType, setPermType] = useState('Camera');
  const [permMode, setPermMode] = useState<'allow_once' | 'temporary' | 'allow' | 'deny'>('temporary');
  const [durationMins, setDurationMins] = useState(15);
  const [unexpectedFlag, setUnexpectedFlag] = useState(false);

  // Threat Intel state
  const [intelFeeds, setIntelFeeds] = useState<Array<{
    id: number;
    indicator: string;
    indicator_type: string;
    threat_type: string;
    source: string;
    confidence: number;
  }>>([]);
  const [intelSearch, setIntelSearch] = useState('');

  // Download Security state
  const [dlResult, setDlResult] = useState<{
    filename: string;
    fileSize: number;
    sha256: string;
    detectedSignature: string;
    riskLevel: string;
    findings: string[];
    virusTotalStatus: string;
    safetyNote: string;
  } | null>(null);
  const [dlHistory, setDlHistory] = useState<Array<{
    id: number;
    filename: string;
    sha256: string;
    risk_level: string;
    created_at: string;
  }>>([]);
  const [dlError, setDlError] = useState<string | null>(null);

  // Browser Extension interactive state
  const [extUrl, setExtUrl] = useState(latestScan?.url || 'https://example.com');
  const [extVerdict, setExtVerdict] = useState<{
    blocked: boolean;
    classification: string;
    securityScore: number;
    tlsValid?: boolean;
    trackerCount?: number;
    vulnerableDepsCount?: number;
    emergencyMode: boolean;
    reason?: string;
  } | null>(null);
  const [extLoading, setExtLoading] = useState(false);
  const [allowBlockDomain, setAllowBlockDomain] = useState('');
  const [domainLists, setDomainLists] = useState<Array<{ id: number; domain: string; list_type: string; reason: string }>>([]);

  const [actionError, setActionError] = useState<string | null>(null);

  const loadPermissions = async () => {
    const res = await apiFetch<{ policies: typeof policies; events: typeof permEvents }>('/api/permissions');
    setPolicies(res.policies);
    setPermEvents(res.events);
  };

  useEffect(() => {
    setActionError(null);
    if (activeSection === 'permissions') {
      loadPermissions().catch(() => undefined);
    } else if (activeSection === 'threat-intel') {
      apiFetch<{ items: typeof intelFeeds }>('/api/threat-intel').then((r) => setIntelFeeds(r.items)).catch(() => undefined);
    } else if (activeSection === 'downloads') {
      apiFetch<{ items: typeof dlHistory }>('/api/downloads').then((r) => setDlHistory(r.items)).catch(() => undefined);
    } else if (activeSection === 'extension') {
      apiFetch<{ items: typeof domainLists }>('/api/lists').then((r) => setDomainLists(r.items)).catch(() => undefined);
    }
  }, [activeSection]);

  const handleSavePermission = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!originInput.trim()) return;
    setActionError(null);
    try {
      await apiFetch('/api/permissions', {
        method: 'POST',
        body: JSON.stringify({
          origin: originInput.trim(),
          permissionType: permType,
          mode: permMode,
          durationMinutes: durationMins,
          unexpected: unexpectedFlag,
        }),
      });
      await loadPermissions();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Sign in via Settings to save permission policies.');
    }
  };

  const handleRevokePermission = async (id: number) => {
    setActionError(null);
    try {
      await apiFetch(`/api/permissions/${id}`, { method: 'DELETE' });
      await loadPermissions();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Unable to revoke permission.');
    }
  };

  const handleFileInspect = async (file: File) => {
    setDlError(null);
    if (file.size > 2 * 1024 * 1024) {
      setDlError('File exceeds 2 MB static inspection limit.');
      return;
    }
    const buf = await file.arrayBuffer();
    const bytes = new Uint8Array(buf);
    let binary = '';
    for (let i = 0; i < bytes.byteLength; i++) {
      binary += String.fromCharCode(bytes[i]);
    }
    const base64 = btoa(binary);
    const res = await apiFetch<NonNullable<typeof dlResult>>('/api/scan/download', {
      method: 'POST',
      body: JSON.stringify({ filename: file.name, contentBase64: base64, mimeType: file.type || 'application/octet-stream' }),
    });
    setDlResult(res);
    const hist = await apiFetch<{ items: typeof dlHistory }>('/api/downloads');
    setDlHistory(hist.items);
  };

  const runSimulatedDoubleExtSample = async () => {
    // Sends benign text header starting with MZ bytes to verify static detector without any executable risk
    const sampleBytes = new TextEncoder().encode('MZ-SIMULATED-HEADER-TEST-NEVER-EXECUTED');
    let bin = '';
    for (const b of sampleBytes) bin += String.fromCharCode(b);
    const res = await apiFetch<NonNullable<typeof dlResult>>('/api/scan/download', {
      method: 'POST',
      body: JSON.stringify({ filename: 'invoice_2026.pdf.exe', contentBase64: btoa(bin), mimeType: 'application/pdf' }),
    });
    setDlResult(res);
    const hist = await apiFetch<{ items: typeof dlHistory }>('/api/downloads');
    setDlHistory(hist.items);
  };

  const runExtensionCheck = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!extUrl.trim()) return;
    setExtLoading(true);
    try {
      const res = await apiFetch<NonNullable<typeof extVerdict>>(`/api/extension/check?url=${encodeURIComponent(extUrl.trim())}`);
      setExtVerdict(res);
    } finally {
      setExtLoading(false);
    }
  };

  const addDomainList = async (listType: 'allowlist' | 'blocklist') => {
    if (!allowBlockDomain.trim()) return;
    setActionError(null);
    try {
      await apiFetch('/api/lists', {
        method: 'POST',
        body: JSON.stringify({ domain: allowBlockDomain.trim(), listType, reason: `Added via Extension Manager` }),
      });
      setAllowBlockDomain('');
      const res = await apiFetch<{ items: typeof domainLists }>('/api/lists');
      setDomainLists(res.items);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Sign in via Settings to manage allowlist/blocklist rules.');
    }
  };

  const removeDomainList = async (id: number) => {
    setActionError(null);
    try {
      await apiFetch(`/api/lists/${id}`, { method: 'DELETE' });
      const res = await apiFetch<{ items: typeof domainLists }>('/api/lists');
      setDomainLists(res.items);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Unable to remove domain rule.');
    }
  };

  if (activeSection === 'permissions') {
    return (
      <div className="space-y-6">
        <section className="bg-[#0D1629] border border-slate-800 rounded-lg p-6 space-y-4">
          <div>
            <h3 className="text-base font-semibold text-slate-100">Zero Trust Permission Control Engine</h3>
            <p className="text-xs text-slate-400 mt-1">
              Grant least-privilege temporary or one-time permissions that expire automatically. Respects native browser security boundaries.
            </p>
          </div>
          <form onSubmit={handleSavePermission} className="grid grid-cols-1 md:grid-cols-5 gap-3 items-end">
            <div className="md:col-span-2">
              <label className="block text-xs text-slate-400 mb-1">Website Origin</label>
              <input
                type="text"
                value={originInput}
                onChange={(e) => setOriginInput(e.target.value)}
                className="w-full px-3 py-2 bg-[#070D1A] border border-slate-700 rounded-md text-xs text-slate-100 font-mono"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Resource</label>
              <select
                value={permType}
                onChange={(e) => setPermType(e.target.value)}
                className="w-full px-3 py-2 bg-[#070D1A] border border-slate-700 rounded-md text-xs text-slate-100"
              >
                {PERMISSION_TYPES.map((p) => (
                  <option key={p} value={p}>{p}</option>
                ))}
              </select>
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Grant Mode</label>
              <select
                value={permMode}
                onChange={(e) => setPermMode(e.target.value as typeof permMode)}
                className="w-full px-3 py-2 bg-[#070D1A] border border-slate-700 rounded-md text-xs text-slate-100"
              >
                <option value="temporary">Temporary (Auto-Expire)</option>
                <option value="allow_once">One-Time (5 min)</option>
                <option value="deny">Deny Access</option>
                <option value="allow">Allow</option>
              </select>
            </div>
            <div className="flex gap-2 items-center">
              {permMode === 'temporary' && (
                <input
                  type="number"
                  min={1}
                  max={1440}
                  value={durationMins}
                  onChange={(e) => setDurationMins(Number(e.target.value))}
                  aria-label="Duration minutes"
                  className="w-16 px-2 py-2 bg-[#070D1A] border border-slate-700 rounded-md text-xs text-slate-100 font-mono"
                />
              )}
              <button
                type="submit"
                className="flex-1 px-4 py-2 bg-sky-500 hover:bg-sky-400 text-slate-950 font-semibold text-xs rounded-md whitespace-nowrap"
              >
                Apply Policy
              </button>
            </div>
          </form>
          <label className="inline-flex items-center gap-2 text-xs text-slate-400 cursor-pointer">
            <input
              type="checkbox"
              checked={unexpectedFlag}
              onChange={(e) => setUnexpectedFlag(e.target.checked)}
              className="rounded border-slate-600 bg-slate-900"
            />
            <span>Flag as unexpected background permission request (triggers security alert)</span>
          </label>
          {actionError && <div className="text-xs text-rose-400">{actionError}</div>}
        </section>

        <section className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <div className="bg-[#0D1629] border border-slate-800 rounded-lg p-6">
            <h4 className="text-sm font-semibold text-slate-100 mb-3">Active Policies</h4>
            {policies.length === 0 ? (
              <p className="text-xs text-slate-400">No active site permission policies configured.</p>
            ) : (
              <div className="divide-y divide-slate-800">
                {policies.map((p) => (
                  <div key={p.id} className="py-3 flex items-center justify-between gap-3">
                    <div>
                      <div className="text-xs font-mono text-slate-100">{p.origin}</div>
                      <div className="text-xs text-slate-400 mt-0.5 flex items-center gap-2">
                        <span>{p.permission_type}</span>
                        <span>·</span>
                        <span>{p.mode}</span>
                        {p.expires_at && (
                          <>
                            <span>·</span>
                            <span className="inline-flex items-center gap-1 font-mono text-amber-400">
                              <Clock className="w-3 h-3" /> Expires {p.expires_at.slice(11, 19)} UTC
                            </span>
                          </>
                        )}
                      </div>
                    </div>
                    <button
                      onClick={() => handleRevokePermission(p.id)}
                      className="p-1.5 text-slate-400 hover:text-rose-400"
                      aria-label="Revoke permission"
                    >
                      <Trash2 className="w-4 h-4" />
                    </button>
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="bg-[#0D1629] border border-slate-800 rounded-lg p-6">
            <h4 className="text-sm font-semibold text-slate-100 mb-3">Permission Audit History</h4>
            {permEvents.length === 0 ? (
              <p className="text-xs text-slate-400">Permission changes and revocations appear here.</p>
            ) : (
              <div className="divide-y divide-slate-800 max-h-80 overflow-y-auto">
                {permEvents.map((ev) => (
                  <div key={ev.id} className="py-2.5 text-xs flex justify-between gap-3">
                    <div>
                      <span className="font-mono text-slate-200">{ev.origin}</span>
                      <div className="text-slate-400 mt-0.5">
                        {ev.permission_type} · {ev.action} {ev.was_unexpected ? '· Unexpected Request' : ''}
                      </div>
                    </div>
                    <span className="font-mono text-slate-500 whitespace-nowrap">{ev.created_at.slice(0, 16).replace('T', ' ')}</span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </section>
      </div>
    );
  }

  if (activeSection === 'threat-intel') {
    const filtered = intelFeeds.filter(
      (f) => f.indicator.includes(intelSearch.toLowerCase()) || f.threat_type.toLowerCase().includes(intelSearch.toLowerCase())
    );
    return (
      <section className="bg-[#0D1629] border border-slate-800 rounded-lg overflow-hidden">
        <div className="p-6 border-b border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div>
            <h3 className="text-base font-semibold text-slate-100">Threat Intelligence Indicators (IOCs)</h3>
            <p className="text-xs text-slate-400 mt-0.5">Local IOC database combined with URLhaus, Google Safe Browsing, and VirusTotal integrations.</p>
          </div>
          <input
            type="text"
            value={intelSearch}
            onChange={(e) => setIntelSearch(e.target.value)}
            placeholder="Filter indicators..."
            className="px-3 py-2 bg-[#070D1A] border border-slate-700 rounded-md text-xs text-slate-100"
          />
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="bg-[#131F38] text-xs text-slate-400 border-b border-slate-800">
                <th className="py-3 px-4 font-medium">Indicator</th>
                <th className="py-3 px-4 font-medium">Type</th>
                <th className="py-3 px-4 font-medium">Classification</th>
                <th className="py-3 px-4 font-medium">Source</th>
                <th className="py-3 px-4 font-medium text-right">Confidence</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80 text-xs">
              {filtered.map((item) => (
                <tr key={item.id}>
                  <td className="py-3 px-4 font-mono text-slate-100">{item.indicator}</td>
                  <td className="py-3 px-4 text-slate-300">{item.indicator_type}</td>
                  <td className="py-3 px-4 text-rose-300">{item.threat_type}</td>
                  <td className="py-3 px-4 text-slate-400">{item.source}</td>
                  <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-200">{item.confidence}%</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    );
  }

  if (activeSection === 'downloads') {
    return (
      <div className="space-y-6">
        <section className="bg-[#0D1629] border border-slate-800 rounded-lg p-6 space-y-4">
          <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
            <div>
              <h3 className="text-base font-semibold text-slate-100 flex items-center gap-2">
                <FileWarning className="w-4 h-4 text-sky-400" />
                <span>Static Download Security Inspector</span>
              </h3>
              <p className="text-xs text-slate-400 mt-1">
                Computes SHA-256 hash, verifies magic bytes against declared extension, detects double-extension spoofing, and never executes files.
              </p>
            </div>
            <button
              onClick={runSimulatedDoubleExtSample}
              className="px-4 py-2 bg-[#131F38] hover:bg-slate-800 border border-slate-700 text-xs font-medium text-slate-100 rounded-md whitespace-nowrap"
            >
              Test Spoofed File Sample
            </button>
          </div>

          <label className="flex flex-col items-center justify-center border border-dashed border-slate-700 hover:border-sky-500 rounded-lg p-8 bg-[#070D1A] cursor-pointer transition-colors">
            <Upload className="w-6 h-6 text-sky-400 mb-2" />
            <span className="text-sm font-medium text-slate-200">Select a file to inspect (max 2 MB)</span>
            <span className="text-xs text-slate-500 mt-1">Analyzed statically in memory via SHA-256 and magic-byte signatures</span>
            <input
              type="file"
              className="hidden"
              onChange={(e) => {
                const file = e.target.files?.[0];
                if (file) handleFileInspect(file);
              }}
            />
          </label>

          {dlError && <div className="text-xs text-rose-400">{dlError}</div>}

          {dlResult && (
            <div className="p-5 bg-[#131F38] border border-slate-800 rounded-md space-y-3 text-sm">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-mono font-semibold text-slate-100">{dlResult.filename}</span>
                <span className="font-semibold text-amber-400">{dlResult.riskLevel}</span>
              </div>
              <div className="text-xs font-mono text-slate-400 break-all">SHA-256: {dlResult.sha256}</div>
              <div className="text-xs text-slate-300">Detected Signature: {dlResult.detectedSignature} · VirusTotal: {dlResult.virusTotalStatus}</div>
              <ul className="list-disc pl-5 text-xs text-slate-200 space-y-1">
                {dlResult.findings.map((f, idx) => (
                  <li key={idx}>{f}</li>
                ))}
              </ul>
              <div className="text-xs text-slate-400">{dlResult.safetyNote}</div>
            </div>
          )}
        </section>

        <section className="bg-[#0D1629] border border-slate-800 rounded-lg p-6">
          <h4 className="text-sm font-semibold text-slate-100 mb-3">Recent Download Inspections</h4>
          {dlHistory.length === 0 ? (
            <p className="text-xs text-slate-400">No download inspections recorded yet.</p>
          ) : (
            <div className="divide-y divide-slate-800 text-xs">
              {dlHistory.map((item) => (
                <div key={item.id} className="py-2.5 flex items-center justify-between gap-4">
                  <div className="min-w-0">
                    <div className="font-mono text-slate-100 truncate">{item.filename}</div>
                    <div className="font-mono text-slate-500 truncate">{item.sha256}</div>
                  </div>
                  <span className="font-medium text-slate-200 shrink-0">{item.risk_level}</span>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>
    );
  }

  // Browser Extension section
  return (
    <div className="space-y-6">
      <section className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-[#0D1629] border border-slate-800 rounded-lg p-6 space-y-4">
          <div className="flex items-center gap-2">
            <Puzzle className="w-5 h-5 text-sky-400" />
            <h3 className="text-base font-semibold text-slate-100">Browser Extension Popup & Endpoint Simulator</h3>
          </div>
          <p className="text-xs text-slate-400 leading-relaxed">
            The Chrome Manifest V3 & Firefox WebExtensions bundle lives in <code className="text-slate-200">/extension</code> and calls{' '}
            <code className="text-slate-200">/api/extension/check</code> in real time as tabs load.
          </p>
          <form onSubmit={runExtensionCheck} className="flex gap-2">
            <input
              type="text"
              value={extUrl}
              onChange={(e) => setExtUrl(e.target.value)}
              className="flex-1 px-3 py-2 bg-[#070D1A] border border-slate-700 rounded-md text-xs text-slate-100 font-mono"
            />
            <button
              type="submit"
              disabled={extLoading}
              className="px-4 py-2 bg-sky-500 hover:bg-sky-400 text-slate-950 text-xs font-semibold rounded-md whitespace-nowrap"
            >
              {extLoading ? 'Checking...' : 'Test Extension API'}
            </button>
          </form>

          {/* Extension Popup Preview */}
          <div className="max-w-sm bg-[#070D1A] border border-slate-700 rounded-lg p-4 space-y-3">
            <div className="flex items-center justify-between border-b border-slate-800 pb-2">
              <span className="text-xs font-bold tracking-wider text-sky-400">WEBGUARD EXTENSION</span>
              <span className="text-xs text-slate-400">{extVerdict?.emergencyMode ? 'Emergency Mode' : 'Active'}</span>
            </div>
            <div className="flex items-baseline justify-between">
              <span className="text-2xl font-bold font-mono tabular-nums text-slate-100">
                {extVerdict ? `${extVerdict.securityScore}/100` : '--'}
              </span>
              <span className="text-xs font-semibold text-slate-200">{extVerdict?.classification ?? 'Ready to inspect'}</span>
            </div>
            <div className="grid grid-cols-3 gap-2 text-xs">
              <div className="p-2 bg-[#0D1629] border border-slate-800 rounded">
                <div className="text-slate-400">TLS</div>
                <div className="font-semibold text-slate-100">{extVerdict ? (extVerdict.tlsValid ? 'Valid' : 'Issue') : '--'}</div>
              </div>
              <div className="p-2 bg-[#0D1629] border border-slate-800 rounded">
                <div className="text-slate-400">Trackers</div>
                <div className="font-semibold text-slate-100">{extVerdict?.trackerCount ?? 0}</div>
              </div>
              <div className="p-2 bg-[#0D1629] border border-slate-800 rounded">
                <div className="text-slate-400">Dep CVEs</div>
                <div className="font-semibold text-slate-100">{extVerdict?.vulnerableDepsCount ?? 0}</div>
              </div>
            </div>
            {extVerdict?.blocked && (
              <div className="p-2 bg-rose-950/60 border border-rose-900 rounded text-xs text-rose-200">
                Navigation blocked: {extVerdict.reason || 'High-risk verdict under active protection policy.'}
              </div>
            )}
          </div>
        </div>

        <div className="bg-[#0D1629] border border-slate-800 rounded-lg p-6 space-y-4">
          <div className="flex items-center gap-2">
            <Shield className="w-5 h-5 text-sky-400" />
            <h3 className="text-base font-semibold text-slate-100">Allowlist & Blocklist Rules</h3>
          </div>
          <div className="flex flex-col sm:flex-row gap-2">
            <input
              type="text"
              value={allowBlockDomain}
              onChange={(e) => setAllowBlockDomain(e.target.value)}
              placeholder="suspicious-domain.example"
              className="flex-1 px-3 py-2 bg-[#070D1A] border border-slate-700 rounded-md text-xs text-slate-100 font-mono"
            />
            <button
              onClick={() => addDomainList('blocklist')}
              className="px-3 py-2 bg-rose-900/70 hover:bg-rose-800 text-rose-100 text-xs font-semibold rounded-md whitespace-nowrap"
            >
              Block Domain
            </button>
            <button
              onClick={() => addDomainList('allowlist')}
              className="px-3 py-2 bg-slate-800 hover:bg-slate-700 text-slate-100 text-xs font-semibold rounded-md whitespace-nowrap"
            >
              Allow Domain
            </button>
          </div>
          {actionError && <div className="text-xs text-rose-400">{actionError}</div>}
          <div className="divide-y divide-slate-800 max-h-60 overflow-y-auto">
            {domainLists.length === 0 ? (
              <p className="text-xs text-slate-400 py-4">No custom domain allowlist or blocklist entries yet.</p>
            ) : (
              domainLists.map((item) => (
                <div key={item.id} className="py-2.5 flex items-center justify-between text-xs">
                  <div>
                    <span className="font-mono text-slate-100">{item.domain}</span>
                    <span className="ml-2 text-slate-400">· {item.list_type}</span>
                  </div>
                  <button onClick={() => removeDomainList(item.id)} className="text-slate-400 hover:text-rose-400">
                    Remove
                  </button>
                </div>
              ))
            )}
          </div>
        </div>
      </section>
    </div>
  );
}
