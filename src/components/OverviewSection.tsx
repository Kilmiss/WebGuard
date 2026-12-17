import { useEffect, useState } from 'react';
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer,
  CartesianGrid,
  AreaChart,
  Area,
} from 'recharts';
import { ArrowRight, CheckCircle, ShieldAlert, Search } from 'lucide-react';
import { apiFetch } from '../lib/api';
import { ClassificationText } from './StatusIndicator';
import type { ProtectionSettings, SectionId } from '../types/webguard';

interface OverviewResponse {
  stats: {
    totalScans: number;
    averageScore: number | null;
    averageLatencyMs: number | null;
    openAlerts: number;
    activePermissions: number;
    blockedDomains: number;
    threatIndicators: number;
  };
  classificationCounts: Array<{ classification: string; count: number }>;
  recentScans: Array<{
    id: number;
    url: string;
    hostname: string;
    security_score: number;
    classification: string;
    tls_valid: number;
    tls_protocol: string | null;
    latency_ms: number;
    created_at: string;
  }>;
  recentAlerts: Array<{
    id: number;
    origin: string;
    severity: string;
    category: string;
    title: string;
    description: string;
    status: string;
    created_at: string;
  }>;
  settings: ProtectionSettings;
}

interface OverviewSectionProps {
  onNavigate: (section: SectionId) => void;
  onQuickScan: (url: string) => void;
  refreshSignal: number;
}

export function OverviewSection({ onNavigate, onQuickScan, refreshSignal }: OverviewSectionProps) {
  const [data, setData] = useState<OverviewResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [quickUrl, setQuickUrl] = useState('');

  useEffect(() => {
    let active = true;
    setLoading(true);
    apiFetch<OverviewResponse>('/api/overview')
      .then((res) => {
        if (active) {
          setData(res);
          setError(null);
        }
      })
      .catch((err) => {
        if (active) setError(err instanceof Error ? err.message : 'Unable to load overview metrics');
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [refreshSignal]);

  const acknowledgeAlert = async (id: number) => {
    await apiFetch(`/api/alerts/${id}`, {
      method: 'PATCH',
      body: JSON.stringify({ status: 'resolved' }),
    });
    const updated = await apiFetch<OverviewResponse>('/api/overview');
    setData(updated);
  };

  const handleQuickSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!quickUrl.trim()) return;
    onQuickScan(quickUrl.trim());
  };

  if (loading && !data) {
    return (
      <div className="space-y-6">
        <div className="h-28 bg-[#0D1629] border border-slate-800 rounded-lg animate-pulse" />
        <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
          {[1, 2, 3, 4].map((i) => (
            <div key={i} className="h-24 bg-[#0D1629] border border-slate-800 rounded-lg animate-pulse" />
          ))}
        </div>
      </div>
    );
  }

  if (error) {
    return (
      <div className="p-6 bg-[#0D1629] border border-rose-900/60 rounded-lg text-rose-300 text-sm">
        Failed to load dashboard telemetry: {error}
      </div>
    );
  }

  const stats = data?.stats;
  const chartClassification = (data?.classificationCounts.length
    ? data.classificationCounts
    : [
        { classification: 'Safe', count: 0 },
        { classification: 'Low Risk', count: 0 },
        { classification: 'Suspicious', count: 0 },
        { classification: 'High Risk', count: 0 },
        { classification: 'Malicious', count: 0 },
      ]);

  const trendData = (data?.recentScans ?? [])
    .slice()
    .reverse()
    .map((s, idx) => ({
      name: s.hostname.slice(0, 14) || `#${idx + 1}`,
      score: s.security_score,
      latency: s.latency_ms,
    }));

  return (
    <div className="space-y-8">
      {/* Primary Hero Quick Scan Anchor */}
      <section className="bg-[#0D1629] border border-slate-800 rounded-lg p-6">
        <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-6">
          <div className="max-w-2xl">
            <h2 className="text-xl font-semibold text-slate-100">Zero Trust Website Inspection</h2>
            <p className="mt-1.5 text-sm text-slate-400 leading-relaxed">
              Verify URL authenticity, live SSL/TLS chains, third-party script dependencies, and phishing signals in real time before trusting a site.
            </p>
          </div>
          <form onSubmit={handleQuickSubmit} className="flex flex-col sm:flex-row gap-3 w-full lg:max-w-lg">
            <div className="relative flex-1">
              <Search className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="text"
                value={quickUrl}
                onChange={(e) => setQuickUrl(e.target.value)}
                placeholder="https://example.com"
                aria-label="Website URL to scan"
                className="w-full pl-10 pr-4 py-2.5 bg-[#070D1A] border border-slate-700 rounded-md text-sm text-slate-100 placeholder-slate-500 focus:outline-none focus:border-sky-500"
              />
            </div>
            <button
              type="submit"
              className="px-5 py-2.5 bg-sky-500 hover:bg-sky-400 text-slate-950 font-semibold text-sm rounded-md transition-colors whitespace-nowrap shrink-0 inline-flex items-center justify-center gap-2"
            >
              <span>Run Security Scan</span>
              <ArrowRight className="w-4 h-4" />
            </button>
          </form>
        </div>
      </section>

      {/* KPI Metrics Row */}
      <section className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-[#0D1629] border border-slate-800 rounded-lg p-5">
          <div className="text-xs text-slate-400">Websites Scanned</div>
          <div className="mt-2 text-2xl font-semibold font-mono tabular-nums text-slate-100">
            {stats?.totalScans ?? 0}
          </div>
          <div className="mt-1 text-xs text-slate-500 tabular-nums">
            Avg latency {stats?.averageLatencyMs !== null && stats?.averageLatencyMs !== undefined ? `${stats.averageLatencyMs} ms` : 'N/A'}
          </div>
        </div>

        <div className="bg-[#0D1629] border border-slate-800 rounded-lg p-5">
          <div className="text-xs text-slate-400">Average Trust Score</div>
          <div className="mt-2 text-2xl font-semibold font-mono tabular-nums text-slate-100">
            {stats?.averageScore !== null && stats?.averageScore !== undefined ? `${stats.averageScore}/100` : 'No scans'}
          </div>
          <div className="mt-1 text-xs text-slate-500">Multi-signal composite rating</div>
        </div>

        <div className="bg-[#0D1629] border border-slate-800 rounded-lg p-5">
          <div className="text-xs text-slate-400">Open Security Alerts</div>
          <div className="mt-2 text-2xl font-semibold font-mono tabular-nums text-amber-400">
            {stats?.openAlerts ?? 0}
          </div>
          <div className="mt-1 text-xs text-slate-500 tabular-nums">
            {stats?.blockedDomains ?? 0} blocked domains · {stats?.threatIndicators ?? 0} active IOCs
          </div>
        </div>

        <div className="bg-[#0D1629] border border-slate-800 rounded-lg p-5">
          <div className="text-xs text-slate-400">Active Permission Grants</div>
          <div className="mt-2 text-2xl font-semibold font-mono tabular-nums text-slate-100">
            {stats?.activePermissions ?? 0}
          </div>
          <div className="mt-1 text-xs text-slate-500">
            Mode: {data?.settings.emergency_mode ? 'Emergency Lockdown' : data?.settings.protection_level ?? 'standard'}
          </div>
        </div>
      </section>

      {/* Analytics Charts */}
      <section className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-[#0D1629] border border-slate-800 rounded-lg p-6">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h3 className="text-base font-semibold text-slate-100">Risk Classification Distribution</h3>
              <p className="text-xs text-slate-400 mt-0.5">Recorded scan verdicts across all modules</p>
            </div>
          </div>
          <div className="h-60 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={chartClassification} margin={{ top: 8, right: 12, left: -16, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                <XAxis dataKey="classification" tick={{ fill: '#94A3B8', fontSize: 11 }} axisLine={{ stroke: '#334155' }} />
                <YAxis allowDecimals={false} tick={{ fill: '#94A3B8', fontSize: 11 }} axisLine={{ stroke: '#334155' }} />
                <Tooltip
                  contentStyle={{ backgroundColor: '#070D1A', borderColor: '#334155', color: '#E2E8F0', fontSize: '12px' }}
                />
                <Bar dataKey="count" fill="#0EA5E9" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="bg-[#0D1629] border border-slate-800 rounded-lg p-6">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h3 className="text-base font-semibold text-slate-100">Recent Website Trust Scores</h3>
              <p className="text-xs text-slate-400 mt-0.5">Chronological score trajectory (0–100)</p>
            </div>
          </div>
          <div className="h-60 w-full">
            {trendData.length === 0 ? (
              <div className="h-full flex flex-col items-center justify-center text-center text-sm text-slate-400">
                <p>No website scans recorded yet.</p>
                <button
                  onClick={() => onQuickScan('https://example.com')}
                  className="mt-3 px-4 py-2 text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-100 rounded-md"
                >
                  Scan Sample Site (example.com)
                </button>
              </div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={trendData} margin={{ top: 8, right: 12, left: -16, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                  <XAxis dataKey="name" tick={{ fill: '#94A3B8', fontSize: 11 }} axisLine={{ stroke: '#334155' }} />
                  <YAxis domain={[0, 100]} tick={{ fill: '#94A3B8', fontSize: 11 }} axisLine={{ stroke: '#334155' }} />
                  <Tooltip
                    contentStyle={{ backgroundColor: '#070D1A', borderColor: '#334155', color: '#E2E8F0', fontSize: '12px' }}
                  />
                  <Area type="monotone" dataKey="score" stroke="#38BDF8" fill="#0EA5E9" fillOpacity={0.2} />
                </AreaChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>
      </section>

      {/* Recent Scans & Security Alerts */}
      <section className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-[#0D1629] border border-slate-800 rounded-lg p-6">
          <div className="flex items-center justify-between mb-4">
            <h3 className="text-base font-semibold text-slate-100">Recent Website Scans</h3>
            <button
              onClick={() => onNavigate('history')}
              className="text-xs font-medium text-sky-400 hover:text-sky-300 whitespace-nowrap"
            >
              View History
            </button>
          </div>
          {data?.recentScans.length === 0 ? (
            <p className="text-sm text-slate-400 py-6">Run your first scan above to inspect URLs, TLS chains, and scripts.</p>
          ) : (
            <div className="divide-y divide-slate-800/80">
              {data?.recentScans.slice(0, 6).map((scan) => (
                <div key={scan.id} className="py-3 flex items-center justify-between gap-4">
                  <div className="min-w-0">
                    <div className="text-sm font-medium text-slate-100 truncate">{scan.hostname}</div>
                    <div className="text-xs text-slate-400 font-mono tabular-nums mt-0.5">
                      {scan.tls_protocol || 'No TLS'} · {scan.latency_ms} ms · {scan.created_at.slice(0, 16).replace('T', ' ')}
                    </div>
                  </div>
                  <div className="flex items-center gap-4 shrink-0">
                    <span className="font-mono text-sm font-semibold tabular-nums text-slate-200">
                      {scan.security_score}/100
                    </span>
                    <ClassificationText classification={scan.classification} />
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="bg-[#0D1629] border border-slate-800 rounded-lg p-6">
          <div className="flex items-center justify-between mb-4">
            <h3 className="text-base font-semibold text-slate-100">Recent Security Alerts</h3>
            <button
              onClick={() => onNavigate('settings')}
              className="text-xs font-medium text-sky-400 hover:text-sky-300 whitespace-nowrap"
            >
              Protection Controls
            </button>
          </div>
          {data?.recentAlerts.length === 0 ? (
            <div className="py-6 flex items-center gap-2.5 text-sm text-slate-400">
              <CheckCircle className="w-4 h-4 text-emerald-400 shrink-0" />
              <span>No active security alerts recorded.</span>
            </div>
          ) : (
            <div className="divide-y divide-slate-800/80">
              {data?.recentAlerts.slice(0, 6).map((alert) => (
                <div key={alert.id} className="py-3 flex items-start justify-between gap-3">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2 text-sm font-medium text-slate-100">
                      <ShieldAlert className="w-4 h-4 text-amber-400 shrink-0" />
                      <span className="truncate">{alert.title}</span>
                    </div>
                    <p className="text-xs text-slate-400 mt-1 line-clamp-2">{alert.description}</p>
                    <div className="text-xs text-slate-500 mt-1 font-mono">
                      {alert.severity} · {alert.category} · {alert.status}
                    </div>
                  </div>
                  {alert.status !== 'resolved' && (
                    <button
                      onClick={() => acknowledgeAlert(alert.id)}
                      className="px-3 py-1.5 text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 rounded-md whitespace-nowrap shrink-0"
                    >
                      Resolve
                    </button>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      </section>
    </div>
  );
}
