export type SectionId =
  | 'overview'
  | 'scanner'
  | 'url-auth'
  | 'tls-checker'
  | 'dependencies'
  | 'permissions'
  | 'threat-intel'
  | 'phishing'
  | 'privacy'
  | 'downloads'
  | 'extension'
  | 'history'
  | 'reports'
  | 'settings'
  | 'admin';

export type Classification =
  | 'Safe'
  | 'Low Risk'
  | 'Suspicious'
  | 'High Risk'
  | 'Malicious'
  | 'Unknown / Insufficient Evidence';

export interface CheckItem {
  id: string;
  module: string;
  label: string;
  status: 'pass' | 'warn' | 'fail' | 'unavailable';
  detail: string;
  weight: number;
}

export interface TlsInspection {
  available: boolean;
  valid: boolean;
  authorizationError: string | null;
  protocol: string | null;
  cipherName: string | null;
  subjectCN: string | null;
  subjectAltNames: string[];
  issuerOrg: string | null;
  issuerCN: string | null;
  validFrom: string | null;
  validTo: string | null;
  daysRemaining: number | null;
  expired: boolean;
  selfSigned: boolean;
  hostnameMismatch: boolean;
  weakProtocol: boolean;
  weakCipher: boolean;
  fingerprint256: string | null;
  serialNumber: string | null;
  chainDepth: number;
  warnings: string[];
  trustDistinctionNote: string;
}

export interface DependencyFinding {
  name: string;
  version: string | null;
  category: string;
  sourceUrl: string;
  thirdParty: boolean;
  domain: string;
  severity: 'Critical' | 'High' | 'Medium' | 'Low' | 'Informational';
  cveIds: string[];
  advisory: string;
  mixedContent: boolean;
}

export interface TrackerFinding {
  name: string;
  domain: string;
  category: string;
  dataCategories: string[];
}

export interface FullScanReport {
  id: number | null;
  url: string;
  finalUrl: string;
  hostname: string;
  httpStatus: number | null;
  fetchError: string | null;
  securityScore: number;
  classification: Classification;
  latencyMs: number;
  scannedAt: string;
  checks: CheckItem[];
  urlAnalysis: {
    normalizedUrl: string;
    hostname: string;
    protocol: string;
    isIpBased: boolean;
    hasPunycodeOrUnicode: boolean;
    isUrlShortener: boolean;
    typosquattingMatch: { brand: string; distance: number } | null;
    suspiciousSubdomains: boolean;
    suspiciousParams: string[];
    hasEmbeddedCredentials: boolean;
    dns: {
      available: boolean;
      aRecords: string[];
      mxRecords: string[];
      hasSpf: boolean;
      hasDmarc: boolean;
    };
    rdap: {
      available: boolean;
      registeredAt: string | null;
      domainAgeDays: number | null;
      registrar: string | null;
      note: string;
    };
    redirects: Array<{ step: number; url: string; status: number; crossOrigin: boolean }>;
    securityHeaders: Record<string, string | null>;
    threatIntel: {
      localFeedMatch: { indicator: string; threatType: string; source: string } | null;
      urlhausStatus: string;
      urlhausDetail: string;
      safeBrowsingStatus: string;
      safeBrowsingDetail: string;
      virusTotalStatus: string;
      virusTotalDetail: string;
    };
  };
  tls: TlsInspection;
  dependencies: {
    available: boolean;
    totalExternalResources: number;
    dependencies: DependencyFinding[];
    trackers: TrackerFinding[];
    phishingSignals: {
      hasPasswordForm: boolean;
      crossOriginFormAction: string | null;
      obfuscatedScriptPatterns: number;
      permissionRequestHooks: string[];
      brandImpersonationHint: string | null;
      mixedContentCount: number;
    };
    sbomCycloneDx: Record<string, unknown>;
  };
  aiInsight: {
    available: boolean;
    summary: string;
    keyRisks: string[];
    recommendations: string[];
    explainabilityNote: string;
    error?: string;
  };
  trustDisclaimer: string;
}

export interface AuthUser {
  id: number;
  email: string;
  name: string;
  role: 'user' | 'analyst' | 'admin';
  mfaEnabled: boolean;
  mfaVerified: boolean;
  consentTelemetry: boolean;
  retentionDays: number;
}

export interface ProtectionSettings {
  emergency_mode: number;
  protection_level: 'standard' | 'strict' | 'zero_trust';
  block_trackers: number;
  block_malicious_domains: number;
  strict_permissions: number;
  scan_downloads: number;
  store_history: number;
  updated_at: string;
}
