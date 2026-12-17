import { useState } from 'react';
import {
  AlertTriangle,
  Download,
  FileText,
  Globe,
  Lock,
  Package,
  Search,
  ShieldCheck,
  Sparkles,
} from 'lucide-react';
import { apiFetch, exportSbomJson, exportScanReportCsv, exportScanReportPdf } from '../lib/api';
import type { FullScanReport, SectionId } from '../types/webguard';
import { CheckStatusText, ClassificationText } from './StatusIndicator';

interface ScannerWorkspaceProps {
  activeSection: SectionId;
  latestScan: FullScanReport | null;
  onScanComplete: (report: FullScanReport) => void;
  scanning: boolean;
  setScanning: (val: boolean) => void;
}

export function ScannerWorkspace({
  activeSection,
  latestScan,
  onScanComplete,
  scanning,
  setScanning,
}: ScannerWorkspaceProps) {
  const [targetUrl, setTargetUrl] = useState(latestScan?.url || 'https://example.com');
  const [includeAi, setIncludeAi] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Standalone TLS form state
  const [tlsHost, setTlsHost] = useState(latestScan?.hostname || 'example.com');
  const [tlsOnlyResult, setTlsOnlyResult] = useState<{ hostname: string; tls: FullScanReport['tls'] } | null>(null);
  const [tlsLoading, setTlsLoading] = useState(false);

  const runScan = async (urlToScan: string) => {
    setError(null);
    setScanning(true);
    try {
      const report = await apiFetch<FullScanReport>('/api/scan', {
        method: 'POST',
        body: JSON.stringify({ url: urlToScan, includeAi }),
      });
      onScanComplete(report);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Scan failed');
    } finally {
      setScanning(false);
    }
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!targetUrl.trim()) return;
    runScan(targetUrl.trim());
  };

  const runTlsOnly = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!tlsHost.trim()) return;
    setTlsLoading(true);
    setError(null);
    try {
      const res = await apiFetch<{ hostname: string; tls: FullScanReport['tls'] }>('/api/scan/tls', {
        method: 'POST',
        body: JSON.stringify({ host: tlsHost.trim() }),
      });
      setTlsOnlyResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'TLS check failed');
    } finally {
      setTlsLoading(false);
    }
  };

  const activeTls = activeSection === 'tls-checker' && tlsOnlyResult ? tlsOnlyResult.tls : latestScan?.tls ?? null;

  return (
    <div className="space-y-6">
      {/* Unified Target Scanner Bar */}
      <section className="bg-[#0D1629] border border-slate-800 rounded-lg p-6">
        <form onSubmit={handleSubmit} className="flex flex-col md:flex-row gap-3 items-stretch md:items-center">
          <div className="relative flex-1">
            <Search className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              value={targetUrl}
              onChange={(e) => setTargetUrl(e.target.value)}
              placeholder="Enter URL to inspect (e.g. https://github.com or http://testsafebrowsing.appspot.com/s/phishing.html)"
              className="w-full pl-10 pr-4 py-2.5 bg-[#070D1A] border border-slate-700 rounded-md text-sm text-slate-100 placeholder-slate-500 focus:outline-none focus:border-sky-500"
            />
          </div>
          <label className="inline-flex items-center gap-2 text-xs text-slate-300 px-2 whitespace-nowrap cursor-pointer">
            <input
              type="checkbox"
              checked={includeAi}
              onChange={(e) => setIncludeAi(e.target.checked)}
              className="rounded border-slate-600 bg-slate-900 text-sky-500"
            />
            <span>AI Threat Analysis</span>
          </label>
          <button
            type="submit"
            disabled={scanning}
            className="px-5 py-2.5 bg-sky-500 hover:bg-sky-400 disabled:opacity-60 text-slate-950 font-semibold text-sm rounded-md transition-colors whitespace-nowrap shrink-0"
          >
            {scanning ? 'Inspecting...' : 'Analyze Website'}
          </button>
        </form>

        <div className="mt-3 flex flex-wrap items-center gap-x-4 gap-y-2 text-xs text-slate-400">
          <span>Quick test targets:</span>
          {[
            'https://example.com',
            'https://expired.badssl.com',
            'https://self-signed.badssl.com',
            'http://testsafebrowsing.appspot.com/s/phishing.html',
          ].map((preset) => (
            <button
              key={preset}
              type="button"
              onClick={() => {
                setTargetUrl(preset);
                runScan(preset);
              }}
              className="text-sky-400 hover:text-sky-300 underline underline-offset-4 font-mono"
            >
              {preset.replace(/^https?:\/\//, '')}
            </button>
          ))}
        </div>

        {error && (
          <div className="mt-4 p-3 bg-rose-950/50 border border-rose-900 rounded-md text-xs text-rose-300">
            {error}
          </div>
        )}
      </section>

      {!latestScan && activeSection !== 'tls-checker' && (
        <div className="bg-[#0D1629] border border-slate-800 rounded-lg p-10 text-center">
          <Globe className="w-8 h-8 text-sky-400 mx-auto mb-3" />
          <h3 className="text-base font-semibold text-slate-100">No Website Scanned Yet</h3>
          <p className="mt-1 text-sm text-slate-400 max-w-lg mx-auto">
            Submit any public HTTP or HTTPS URL above to execute live DNS, RDAP, SSL/TLS, dependency SCA, tracker, and anti-phishing verification.
          </p>
        </div>
      )}

      {latestScan && (
        <>
          {/* Summary Banner */}
          <section className="bg-[#0D1629] border border-slate-800 rounded-lg p-6">
            <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
              <div className="min-w-0">
                <div className="text-xs text-slate-400 font-mono truncate">
                  {latestScan.finalUrl} · HTTP {latestScan.httpStatus ?? 'Unreachable'} · {latestScan.latencyMs} ms
                </div>
                <div className="mt-2 flex flex-wrap items-center gap-6">
                  <div className="text-3xl font-bold font-mono tabular-nums text-slate-100">
                    {latestScan.securityScore}/100
                  </div>
                  <ClassificationText classification={latestScan.classification} />
                </div>
                <p className="mt-2 text-xs text-slate-400">{latestScan.trustDisclaimer}</p>
              </div>
              <div className="flex flex-wrap items-center gap-2 shrink-0">
                <button
                  onClick={() => exportScanReportPdf(latestScan)}
                  className="px-3.5 py-2 bg-[#131F38] hover:bg-slate-800 border border-slate-700 text-xs font-medium text-slate-100 rounded-md inline-flex items-center gap-1.5 whitespace-nowrap"
                >
                  <FileText className="w-3.5 h-3.5" />
                  <span>Export PDF</span>
                </button>
                <button
                  onClick={() => exportScanReportCsv(latestScan)}
                  className="px-3.5 py-2 bg-[#131F38] hover:bg-slate-800 border border-slate-700 text-xs font-medium text-slate-100 rounded-md inline-flex items-center gap-1.5 whitespace-nowrap"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>Export CSV</span>
                </button>
                <button
                  onClick={() => exportSbomJson(latestScan)}
                  className="px-3.5 py-2 bg-[#131F38] hover:bg-slate-800 border border-slate-700 text-xs font-medium text-slate-100 rounded-md inline-flex items-center gap-1.5 whitespace-nowrap"
                >
                  <Package className="w-3.5 h-3.5" />
                  <span>Download SBOM</span>
                </button>
              </div>
            </div>
          </section>

          {/* AI Explainable Threat Analysis (Overview / Scanner / Threat Intel) */}
          {(activeSection === 'scanner' || activeSection === 'url-auth') && (
            <section className="bg-[#0D1629] border border-slate-800 rounded-lg p-6">
              <div className="flex items-center gap-2 text-base font-semibold text-slate-100">
                <Sparkles className="w-4 h-4 text-sky-400" />
                <h3>Explainable AI Threat Summary</h3>
              </div>
              <p className="mt-2 text-sm text-slate-300 leading-relaxed">{latestScan.aiInsight.summary}</p>
              {latestScan.aiInsight.keyRisks.length > 0 && (
                <div className="mt-4 grid grid-cols-1 md:grid-cols-2 gap-6 pt-4 border-t border-slate-800">
                  <div>
                    <h4 className="text-xs font-semibold text-slate-400 uppercase tracking-wider">Key Evidence Risks</h4>
                    <ul className="mt-2 space-y-1.5 text-sm text-slate-300 list-disc pl-4">
                      {latestScan.aiInsight.keyRisks.map((r, i) => (
                        <li key={i}>{r}</li>
                      ))}
                    </ul>
                  </div>
                  <div>
                    <h4 className="text-xs font-semibold text-slate-400 uppercase tracking-wider">Recommended Actions</h4>
                    <ul className="mt-2 space-y-1.5 text-sm text-slate-300 list-disc pl-4">
                      {latestScan.aiInsight.recommendations.map((rec, i) => (
                        <li key={i}>{rec}</li>
                      ))}
                    </ul>
                  </div>
                </div>
              )}
              <div className="mt-3 text-xs text-slate-500">{latestScan.aiInsight.explainabilityNote}</div>
            </section>
          )}

          {/* Check Breakdown Table */}
          {(activeSection === 'scanner' || activeSection === 'url-auth') && (
            <section className="bg-[#0D1629] border border-slate-800 rounded-lg overflow-hidden">
              <div className="px-6 py-4 border-b border-slate-800 flex items-center justify-between">
                <h3 className="text-base font-semibold text-slate-100">Transparent Verification Checks</h3>
                <span className="text-xs text-slate-400 tabular-nums">{latestScan.checks.length} checks executed</span>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr className="bg-[#131F38] text-xs text-slate-400 border-b border-slate-800">
                      <th className="py-3 px-4 font-medium">Module</th>
                      <th className="py-3 px-4 font-medium">Verification Check</th>
                      <th className="py-3 px-4 font-medium">Status</th>
                      <th className="py-3 px-4 font-medium">Evidence & Detail</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/80 text-sm">
                    {latestScan.checks.map((c) => (
                      <tr key={c.id} className="hover:bg-slate-800/30">
                        <td className="py-3 px-4 font-mono text-xs text-slate-300 whitespace-nowrap">{c.module}</td>
                        <td className="py-3 px-4 font-medium text-slate-100">{c.label}</td>
                        <td className="py-3 px-4">
                          <CheckStatusText status={c.status} />
                        </td>
                        <td className="py-3 px-4 text-slate-300 text-xs leading-relaxed">{c.detail}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          )}

          {/* URL Authentication Deep Dive */}
          {activeSection === 'url-auth' && (
            <section className="grid grid-cols-1 lg:grid-cols-2 gap-6">
              <div className="bg-[#0D1629] border border-slate-800 rounded-lg p-6 space-y-3">
                <h3 className="text-base font-semibold text-slate-100">DNS, RDAP & Redirect Chain</h3>
                <dl className="divide-y divide-slate-800 text-sm">
                  <div className="py-2 flex justify-between gap-4">
                    <dt className="text-slate-400">DNS A Records</dt>
                    <dd className="font-mono text-slate-200 text-right">
                      {latestScan.urlAnalysis.dns.aRecords.join(', ') || 'Unavailable'}
                    </dd>
                  </div>
                  <div className="py-2 flex justify-between gap-4">
                    <dt className="text-slate-400">SPF / DMARC</dt>
                    <dd className="font-mono text-slate-200">
                      SPF: {latestScan.urlAnalysis.dns.hasSpf ? 'Yes' : 'No'} · DMARC: {latestScan.urlAnalysis.dns.hasDmarc ? 'Yes' : 'No'}
                    </dd>
                  </div>
                  <div className="py-2 flex justify-between gap-4">
                    <dt className="text-slate-400">Domain Age (RDAP)</dt>
                    <dd className="font-mono text-slate-200 text-right">
                      {latestScan.urlAnalysis.rdap.available
                        ? `${latestScan.urlAnalysis.rdap.domainAgeDays} days (${latestScan.urlAnalysis.rdap.registeredAt?.slice(0, 10)})`
                        : 'Unavailable'}
                    </dd>
                  </div>
                  <div className="py-2 flex justify-between gap-4">
                    <dt className="text-slate-400">Redirects Observed</dt>
                    <dd className="font-mono text-slate-200">{latestScan.urlAnalysis.redirects.length}</dd>
                  </div>
                </dl>
              </div>

              <div className="bg-[#0D1629] border border-slate-800 rounded-lg p-6 space-y-3">
                <h3 className="text-base font-semibold text-slate-100">Threat Intelligence Feeds & HTTP Headers</h3>
                <dl className="divide-y divide-slate-800 text-sm">
                  <div className="py-2 flex justify-between gap-4">
                    <dt className="text-slate-400">URLhaus Feed</dt>
                    <dd className="text-slate-200 text-right text-xs">{latestScan.urlAnalysis.threatIntel.urlhausDetail}</dd>
                  </div>
                  <div className="py-2 flex justify-between gap-4">
                    <dt className="text-slate-400">Google Safe Browsing</dt>
                    <dd className="text-slate-200 text-right text-xs">{latestScan.urlAnalysis.threatIntel.safeBrowsingDetail}</dd>
                  </div>
                  <div className="py-2 flex justify-between gap-4">
                    <dt className="text-slate-400">VirusTotal</dt>
                    <dd className="text-slate-200 text-right text-xs">{latestScan.urlAnalysis.threatIntel.virusTotalDetail}</dd>
                  </div>
                  <div className="py-2 flex justify-between gap-4">
                    <dt className="text-slate-400">HSTS Header</dt>
                    <dd className="font-mono text-slate-200 text-xs">
                      {latestScan.urlAnalysis.securityHeaders['strict-transport-security'] ? 'Configured' : 'Missing'}
                    </dd>
                  </div>
                  <div className="py-2 flex justify-between gap-4">
                    <dt className="text-slate-400">Content-Security-Policy</dt>
                    <dd className="font-mono text-slate-200 text-xs">
                      {latestScan.urlAnalysis.securityHeaders['content-security-policy'] ? 'Configured' : 'Missing'}
                    </dd>
                  </div>
                </dl>
              </div>
            </section>
          )}
        </>
      )}

      {/* SSL/TLS Checker Deep Dive */}
      {activeSection === 'tls-checker' && (
        <section className="bg-[#0D1629] border border-slate-800 rounded-lg p-6 space-y-5">
          <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-slate-800 pb-4">
            <div>
              <h3 className="text-base font-semibold text-slate-100 flex items-center gap-2">
                <Lock className="w-4 h-4 text-sky-400" />
                <span>Live SSL/TLS Handshake Inspector</span>
              </h3>
              <p className="text-xs text-slate-400 mt-1">
                Inspects live X.509 certificate chain, CA issuer, expiry, hostname match, TLS protocol, and cipher strength.
              </p>
            </div>
            <form onSubmit={runTlsOnly} className="flex gap-2">
              <input
                type="text"
                value={tlsHost}
                onChange={(e) => setTlsHost(e.target.value)}
                placeholder="expired.badssl.com"
                className="px-3 py-2 bg-[#070D1A] border border-slate-700 rounded-md text-xs text-slate-100 font-mono focus:outline-none focus:border-sky-500"
              />
              <button
                type="submit"
                disabled={tlsLoading}
                className="px-4 py-2 bg-sky-500 hover:bg-sky-400 text-slate-950 text-xs font-semibold rounded-md whitespace-nowrap"
              >
                {tlsLoading ? 'Checking...' : 'Check TLS'}
              </button>
            </form>
          </div>

          {activeTls ? (
            <div className="space-y-4">
              <div className="p-4 bg-[#131F38] border border-slate-800 rounded-md text-xs text-slate-300">
                <strong className="text-slate-100">Important Distinction:</strong> {activeTls.trustDistinctionNote}
              </div>

              {activeTls.warnings.length > 0 && (
                <div className="p-4 bg-rose-950/40 border border-rose-900/70 rounded-md space-y-1">
                  {activeTls.warnings.map((w, i) => (
                    <div key={i} className="text-xs text-rose-300 flex items-center gap-2">
                      <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                      <span>{w}</span>
                    </div>
                  ))}
                </div>
              )}

              <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-sm">
                <dl className="divide-y divide-slate-800">
                  <div className="py-2 flex justify-between"><dt className="text-slate-400">Chain Valid</dt><dd className="font-mono text-slate-100">{activeTls.valid ? 'Valid' : 'Invalid'}</dd></div>
                  <div className="py-2 flex justify-between"><dt className="text-slate-400">Protocol</dt><dd className="font-mono text-slate-100">{activeTls.protocol || 'N/A'}</dd></div>
                  <div className="py-2 flex justify-between"><dt className="text-slate-400">Cipher Suite</dt><dd className="font-mono text-slate-100 text-xs">{activeTls.cipherName || 'N/A'}</dd></div>
                  <div className="py-2 flex justify-between"><dt className="text-slate-400">Chain Depth</dt><dd className="font-mono text-slate-100">{activeTls.chainDepth}</dd></div>
                </dl>
                <dl className="divide-y divide-slate-800">
                  <div className="py-2 flex justify-between"><dt className="text-slate-400">Subject CN</dt><dd className="font-mono text-slate-100">{activeTls.subjectCN || 'N/A'}</dd></div>
                  <div className="py-2 flex justify-between"><dt className="text-slate-400">Issuer CA</dt><dd className="font-mono text-slate-100">{activeTls.issuerOrg || activeTls.issuerCN || 'N/A'}</dd></div>
                  <div className="py-2 flex justify-between"><dt className="text-slate-400">Expires</dt><dd className="font-mono text-slate-100">{activeTls.validTo ? `${activeTls.validTo.slice(0, 10)} (${activeTls.daysRemaining}d)` : 'N/A'}</dd></div>
                  <div className="py-2 flex justify-between"><dt className="text-slate-400">Self-Signed / Expired</dt><dd className="font-mono text-slate-100">{activeTls.selfSigned ? 'Self-Signed' : activeTls.expired ? 'Expired' : 'No'}</dd></div>
                </dl>
              </div>
            </div>
          ) : (
            <p className="text-sm text-slate-400">Enter a hostname above to run a live TLS certificate handshake.</p>
          )}
        </section>
      )}

      {/* Dependency Analyzer & SCA / SBOM */}
      {activeSection === 'dependencies' && latestScan && (
        <section className="bg-[#0D1629] border border-slate-800 rounded-lg overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-800 flex flex-wrap items-center justify-between gap-4">
            <div>
              <h3 className="text-base font-semibold text-slate-100">Software Composition Analysis (SCA) & Third-Party Resources</h3>
              <p className="text-xs text-slate-400 mt-0.5">
                Detected {latestScan.dependencies.dependencies.length} external/first-party resources ({latestScan.dependencies.totalExternalResources} third-party)
              </p>
            </div>
            <button
              onClick={() => exportSbomJson(latestScan)}
              className="px-3.5 py-2 bg-sky-500 hover:bg-sky-400 text-slate-950 text-xs font-semibold rounded-md whitespace-nowrap"
            >
              Export CycloneDX 1.5 SBOM
            </button>
          </div>
          {latestScan.dependencies.dependencies.length === 0 ? (
            <p className="p-6 text-sm text-slate-400">No external script, stylesheet, or iframe dependencies extracted from HTML.</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="bg-[#131F38] text-xs text-slate-400 border-b border-slate-800">
                    <th className="py-3 px-4 font-medium">Resource / Library</th>
                    <th className="py-3 px-4 font-medium">Version</th>
                    <th className="py-3 px-4 font-medium">Category</th>
                    <th className="py-3 px-4 font-medium">Origin</th>
                    <th className="py-3 px-4 font-medium">Severity</th>
                    <th className="py-3 px-4 font-medium">Advisory / CVEs</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80 text-xs">
                  {latestScan.dependencies.dependencies.map((dep, idx) => (
                    <tr key={idx} className="hover:bg-slate-800/30">
                      <td className="py-3 px-4 font-mono text-slate-100">{dep.name}</td>
                      <td className="py-3 px-4 font-mono text-slate-300">{dep.version || 'unversioned'}</td>
                      <td className="py-3 px-4 text-slate-300">{dep.category}</td>
                      <td className="py-3 px-4 font-mono text-slate-400">{dep.domain}</td>
                      <td className="py-3 px-4 font-medium text-slate-200">{dep.severity}</td>
                      <td className="py-3 px-4 text-slate-300">
                        {dep.cveIds.length > 0 ? `${dep.cveIds.join(', ')} — ` : ''}
                        {dep.advisory}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}

      {/* Phishing Detection View */}
      {activeSection === 'phishing' && latestScan && (
        <section className="bg-[#0D1629] border border-slate-800 rounded-lg p-6 space-y-5">
          <div className="flex items-center gap-2 text-base font-semibold text-slate-100">
            <ShieldCheck className="w-4 h-4 text-sky-400" />
            <h3>Anti-Phishing & Credential-Harvesting Analysis</h3>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-sm">
            <div className="p-4 bg-[#070D1A] border border-slate-800 rounded-md">
              <div className="text-xs text-slate-400">Typosquatting / Lookalike</div>
              <div className="mt-1 font-medium text-slate-100">
                {latestScan.urlAnalysis.typosquattingMatch
                  ? `Matches ${latestScan.urlAnalysis.typosquattingMatch.brand}`
                  : 'No brand lookalike detected'}
              </div>
            </div>
            <div className="p-4 bg-[#070D1A] border border-slate-800 rounded-md">
              <div className="text-xs text-slate-400">Password Form Action</div>
              <div className="mt-1 font-medium text-slate-100">
                {latestScan.dependencies.phishingSignals.crossOriginFormAction
                  ? `Cross-origin submit: ${latestScan.dependencies.phishingSignals.crossOriginFormAction}`
                  : latestScan.dependencies.phishingSignals.hasPasswordForm
                    ? 'Same-origin password form'
                    : 'No password inputs observed'}
              </div>
            </div>
            <div className="p-4 bg-[#070D1A] border border-slate-800 rounded-md">
              <div className="text-xs text-slate-400">IDN Homograph / Punycode</div>
              <div className="mt-1 font-medium text-slate-100">
                {latestScan.urlAnalysis.hasPunycodeOrUnicode ? 'Punycode / Unicode Alert' : 'Clean ASCII Domain'}
              </div>
            </div>
          </div>
          {latestScan.dependencies.phishingSignals.brandImpersonationHint && (
            <div className="p-4 bg-rose-950/40 border border-rose-900 rounded-md text-xs text-rose-200">
              {latestScan.dependencies.phishingSignals.brandImpersonationHint}
            </div>
          )}
        </section>
      )}

      {/* Privacy Monitor View */}
      {activeSection === 'privacy' && latestScan && (
        <section className="bg-[#0D1629] border border-slate-800 rounded-lg p-6 space-y-5">
          <div>
            <h3 className="text-base font-semibold text-slate-100">Website Activity & Tracker Transparency</h3>
            <p className="text-xs text-slate-400 mt-1">
              Lists external third-party tracking SDKs identified in the page and the categories of user data they typically collect.
            </p>
          </div>
          {latestScan.dependencies.trackers.length === 0 ? (
            <p className="text-sm text-slate-400">No known third-party analytics, ad-retargeting, or session-replay trackers detected on this page.</p>
          ) : (
            <div className="divide-y divide-slate-800">
              {latestScan.dependencies.trackers.map((t, i) => (
                <div key={i} className="py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                  <div>
                    <div className="text-sm font-medium text-slate-100">{t.name}</div>
                    <div className="text-xs text-slate-400 font-mono">{t.domain} · {t.category}</div>
                  </div>
                  <div className="text-xs text-slate-300">Data categories: {t.dataCategories.join(', ')}</div>
                </div>
              ))}
            </div>
          )}
        </section>
      )}
    </div>
  );
}
