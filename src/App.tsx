import { useEffect, useState } from 'react';
import {
  Activity,
  Archive,
  Eye,
  FileBarChart,
  FileWarning,
  Globe,
  History,
  Key,
  LayoutDashboard,
  Lock,
  Menu,
  PackageSearch,
  Puzzle,
  Radar,
  Settings,
  Shield,
  ShieldAlert,
  UserCog,
  X,
} from 'lucide-react';
import { apiFetch } from './lib/api';
import { OverviewSection } from './components/OverviewSection';
import { ScannerWorkspace } from './components/ScannerWorkspace';
import { ProtectionControls } from './components/ProtectionControls';
import { GovernanceReports } from './components/GovernanceReports';
import type { AuthUser, FullScanReport, ProtectionSettings, SectionId } from './types/webguard';

interface NavGroup {
  label: string;
  items: Array<{ id: SectionId; label: string; icon: React.ComponentType<{ className?: string }> }>;
}

const NAV_GROUPS: NavGroup[] = [
  {
    label: 'Monitoring & Analysis',
    items: [
      { id: 'overview', label: 'Overview', icon: LayoutDashboard },
      { id: 'scanner', label: 'Website Scanner', icon: Radar },
      { id: 'url-auth', label: 'URL Authentication', icon: Globe },
      { id: 'tls-checker', label: 'SSL/TLS Checker', icon: Lock },
      { id: 'dependencies', label: 'Dependency Analyzer', icon: PackageSearch },
    ],
  },
  {
    label: 'Protection Controls',
    items: [
      { id: 'permissions', label: 'Permission Manager', icon: Key },
      { id: 'threat-intel', label: 'Threat Intelligence', icon: Activity },
      { id: 'phishing', label: 'Phishing Detection', icon: ShieldAlert },
      { id: 'privacy', label: 'Privacy Monitor', icon: Eye },
      { id: 'downloads', label: 'Download Security', icon: FileWarning },
      { id: 'extension', label: 'Browser Extension', icon: Puzzle },
    ],
  },
  {
    label: 'Governance & Admin',
    items: [
      { id: 'history', label: 'Security History', icon: History },
      { id: 'reports', label: 'Reports & Project ZIP', icon: FileBarChart },
      { id: 'settings', label: 'Settings', icon: Settings },
      { id: 'admin', label: 'Admin Panel', icon: UserCog },
    ],
  },
];

const SECTION_TITLES: Record<SectionId, string> = {
  overview: 'Security Overview',
  scanner: 'Website Security Scanner',
  'url-auth': 'URL Authentication & DNS/RDAP',
  'tls-checker': 'SSL/TLS Certificate Checker',
  dependencies: 'Dependency & Third-Party SCA',
  permissions: 'Permission Manager',
  'threat-intel': 'Threat Intelligence Feeds',
  phishing: 'Anti-Phishing Detection',
  privacy: 'Privacy & Tracker Monitor',
  downloads: 'Download Security Inspector',
  extension: 'Browser Extension',
  history: 'Security History & Incidents',
  reports: 'Reports, Docs & Project ZIP',
  settings: 'Protection Settings & Account',
  admin: 'Administrator Console',
};

export default function App() {
  const [activeSection, setActiveSection] = useState<SectionId>('overview');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [latestScan, setLatestScan] = useState<FullScanReport | null>(null);
  const [scanning, setScanning] = useState(false);
  const [authUser, setAuthUser] = useState<AuthUser | null>(null);
  const [emergencyMode, setEmergencyMode] = useState(false);
  const [refreshSignal, setRefreshSignal] = useState(0);

  const syncSettings = () => {
    apiFetch<{ settings: ProtectionSettings }>('/api/settings')
      .then((res) => setEmergencyMode(res.settings.emergency_mode === 1))
      .catch(() => undefined);
    setRefreshSignal((n) => n + 1);
  };

  useEffect(() => {
    apiFetch<{ user: AuthUser | null }>('/api/auth/status')
      .then((res) => setAuthUser(res.user))
      .catch(() => undefined);
    syncSettings();
  }, []);

  const handleQuickScan = async (url: string) => {
    setActiveSection('scanner');
    setScanning(true);
    try {
      const report = await apiFetch<FullScanReport>('/api/scan', {
        method: 'POST',
        body: JSON.stringify({ url, includeAi: true }),
      });
      setLatestScan(report);
      setRefreshSignal((n) => n + 1);
    } finally {
      setScanning(false);
    }
  };

  const renderSidebarContent = () => (
    <div className="flex flex-col h-full">
      <div className="px-5 h-16 flex items-center gap-2.5 border-b border-slate-800/80 shrink-0">
        <Shield className="w-5 h-5 text-sky-400 shrink-0" />
        <span className="font-display font-bold text-base tracking-tight text-slate-100 whitespace-nowrap">
          WEBGUARD
        </span>
      </div>

      <nav className="flex-1 overflow-y-auto px-3 py-4 space-y-6" aria-label="Primary navigation">
        {NAV_GROUPS.map((group) => (
          <div key={group.label}>
            <div className="px-3 mb-2 text-xs font-medium text-slate-500">{group.label}</div>
            <div className="space-y-0.5">
              {group.items.map((item) => {
                const Icon = item.icon;
                const isActive = activeSection === item.id;
                return (
                  <button
                    key={item.id}
                    onClick={() => {
                      setActiveSection(item.id);
                      setMobileMenuOpen(false);
                    }}
                    className={`w-full flex items-center gap-2.5 px-3 py-2 rounded-md text-xs font-medium transition-colors whitespace-nowrap ${
                      isActive
                        ? 'bg-sky-500/15 text-sky-300 border border-sky-500/30'
                        : 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/50 border border-transparent'
                    }`}
                  >
                    <Icon className="w-4 h-4 shrink-0" />
                    <span className="truncate">{item.label}</span>
                  </button>
                );
              })}
            </div>
          </div>
        ))}
      </nav>
    </div>
  );

  const isScannerGroup = ['scanner', 'url-auth', 'tls-checker', 'dependencies', 'phishing', 'privacy'].includes(activeSection);
  const isProtectionGroup = ['permissions', 'threat-intel', 'downloads', 'extension'].includes(activeSection);

  return (
    <div className="min-h-screen bg-[#070D1A] text-slate-100 flex">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:block w-64 shrink-0 bg-[#0D1629] border-r border-slate-800/80 sticky top-0 h-screen">
        {renderSidebarContent()}
      </aside>

      {/* Mobile Drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div className="w-64 bg-[#0D1629] border-r border-slate-800 h-full">{renderSidebarContent()}</div>
          <button
            className="flex-1 bg-black/60"
            aria-label="Close menu"
            onClick={() => setMobileMenuOpen(false)}
          >
            <span className="sr-only">Close navigation</span>
          </button>
        </div>
      )}

      {/* Main Content Shell */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Clean 3-Zone Top Bar */}
        <header className="h-16 px-4 sm:px-8 border-b border-slate-800/80 bg-[#070D1A]/95 backdrop-blur sticky top-0 z-30 flex items-center justify-between gap-8">
          <div className="flex items-center gap-3 min-w-0">
            <button
              onClick={() => setMobileMenuOpen(!mobileMenuOpen)}
              className="lg:hidden p-2 text-slate-300 hover:text-white rounded-md border border-slate-800"
              aria-label="Toggle navigation"
            >
              {mobileMenuOpen ? <X className="w-4 h-4" /> : <Menu className="w-4 h-4" />}
            </button>
            <h1 className="font-display font-semibold text-base sm:text-lg text-slate-100 truncate">
              {SECTION_TITLES[activeSection]}
            </h1>
          </div>

          <div className="hidden md:flex items-center gap-4 text-xs text-slate-400 whitespace-nowrap shrink-0">
            <span>{emergencyMode ? 'Emergency Protection Active' : 'Zero Trust Monitoring'}</span>
            <span aria-hidden="true">·</span>
            <span>{authUser ? `${authUser.name} (${authUser.role})` : 'Guest Session'}</span>
          </div>

          <div className="flex items-center gap-3 shrink-0">
            <a
              href="/api/export/project-zip"
              download="webguard-complete-project.zip"
              className="px-4 py-2 bg-sky-500 hover:bg-sky-400 text-slate-950 text-xs font-semibold rounded-md transition-colors inline-flex items-center gap-2 whitespace-nowrap shrink-0"
            >
              <Archive className="w-3.5 h-3.5" />
              <span>Download ZIP</span>
            </a>
          </div>
        </header>

        {/* Main Viewport */}
        <main className="flex-1 p-4 sm:p-8 max-w-7xl w-full mx-auto">
          {activeSection === 'overview' && (
            <OverviewSection
              onNavigate={setActiveSection}
              onQuickScan={handleQuickScan}
              refreshSignal={refreshSignal}
            />
          )}

          {isScannerGroup && (
            <ScannerWorkspace
              activeSection={activeSection}
              latestScan={latestScan}
              onScanComplete={(report) => {
                setLatestScan(report);
                setRefreshSignal((n) => n + 1);
              }}
              scanning={scanning}
              setScanning={setScanning}
            />
          )}

          {isProtectionGroup && (
            <ProtectionControls activeSection={activeSection} latestScan={latestScan} />
          )}

          {(activeSection === 'history' ||
            activeSection === 'reports' ||
            activeSection === 'settings' ||
            activeSection === 'admin') && (
            <GovernanceReports
              activeSection={activeSection}
              latestScan={latestScan}
              authUser={authUser}
              onAuthChange={setAuthUser}
              onSettingsUpdated={syncSettings}
            />
          )}
        </main>

        <footer className="px-8 py-4 border-t border-slate-800/80 text-xs text-slate-500 flex flex-col sm:flex-row items-center justify-between gap-2">
          <span>WEBGUARD · AI-Assisted Zero Trust Web Security & Privacy Protection Framework</span>
          <span>Reports reflect automated technical checks and do not constitute formal certification.</span>
        </footer>
      </div>
    </div>
  );
}
