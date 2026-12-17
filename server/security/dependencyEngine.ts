import type { CheckItem } from './urlEngine.ts';

export interface DependencyFinding {
  name: string;
  version: string | null;
  category: 'JS Library' | 'CSS Framework' | 'Analytics / Tracker' | 'Advertising' | 'CDN / Font' | 'External API / Frame' | 'Other Script';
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
  category: 'Analytics' | 'Advertising' | 'Session Replay' | 'Social Pixel' | 'Tag Manager';
  dataCategories: string[];
}

export interface PhishingSignals {
  hasPasswordForm: boolean;
  crossOriginFormAction: string | null;
  obfuscatedScriptPatterns: number;
  permissionRequestHooks: string[];
  brandImpersonationHint: string | null;
  mixedContentCount: number;
}

export interface DependencyAnalysisResult {
  available: boolean;
  totalExternalResources: number;
  dependencies: DependencyFinding[];
  trackers: TrackerFinding[];
  phishingSignals: PhishingSignals;
  sbomCycloneDx: Record<string, unknown>;
  checks: CheckItem[];
}

interface CveRule {
  pkg: string;
  maxSafeVersion: string;
  severity: 'Critical' | 'High' | 'Medium';
  cves: string[];
  advisory: string;
}

const KNOWN_VULNERABLE_LIBS: CveRule[] = [
  {
    pkg: 'jquery',
    maxSafeVersion: '3.5.0',
    severity: 'Medium',
    cves: ['CVE-2020-11022', 'CVE-2020-11023'],
    advisory: 'jQuery < 3.5.0 is vulnerable to cross-site scripting (XSS) via HTML manipulation.',
  },
  {
    pkg: 'lodash',
    maxSafeVersion: '4.17.21',
    severity: 'High',
    cves: ['CVE-2021-23337', 'CVE-2020-8203'],
    advisory: 'Lodash < 4.17.21 has prototype pollution and command injection flaws.',
  },
  {
    pkg: 'bootstrap',
    maxSafeVersion: '4.3.1',
    severity: 'Medium',
    cves: ['CVE-2019-8331'],
    advisory: 'Bootstrap < 4.3.1 is affected by XSS vulnerabilities in tooltip/popover attributes.',
  },
  {
    pkg: 'angular',
    maxSafeVersion: '1.8.0',
    severity: 'High',
    cves: ['CVE-2020-7676', 'CVE-2022-25869'],
    advisory: 'Legacy AngularJS 1.x has unpatched template/XSS vulnerabilities and is End-of-Life.',
  },
  {
    pkg: 'handlebars',
    maxSafeVersion: '4.7.7',
    severity: 'Critical',
    cves: ['CVE-2021-23369'],
    advisory: 'Handlebars < 4.7.7 allows remote code execution via prototype pollution.',
  },
  {
    pkg: 'moment',
    maxSafeVersion: '2.29.4',
    severity: 'High',
    cves: ['CVE-2022-31129'],
    advisory: 'Moment.js < 2.29.4 is vulnerable to inefficient regular expression complexity (ReDoS).',
  },
  {
    pkg: 'axios',
    maxSafeVersion: '1.6.0',
    severity: 'High',
    cves: ['CVE-2023-45857'],
    advisory: 'Axios < 1.6.0 exposes XSRF-TOKEN headers to third-party hosts.',
  },
  {
    pkg: 'dompurify',
    maxSafeVersion: '2.5.0',
    severity: 'High',
    cves: ['CVE-2024-45801'],
    advisory: 'DOMPurify < 2.5.0 is vulnerable to prototype pollution / XSS bypass.',
  },
];

const TRACKER_SIGNATURES: Array<{
  pattern: RegExp;
  name: string;
  category: TrackerFinding['category'];
  dataCategories: string[];
}> = [
  { pattern: /google-analytics\.com|googletagmanager\.com/i, name: 'Google Analytics / GTM', category: 'Analytics', dataCategories: ['Page Views', 'Device Metadata', 'Referrer'] },
  { pattern: /doubleclick\.net|googlesyndication\.com|googleadservices\.com/i, name: 'Google Ads / DoubleClick', category: 'Advertising', dataCategories: ['Ad Identifiers', 'Cross-Site Browsing'] },
  { pattern: /connect\.facebook\.net|facebook\.com\/tr/i, name: 'Meta Pixel', category: 'Social Pixel', dataCategories: ['Session Events', 'Cross-Site Identity'] },
  { pattern: /hotjar\.com/i, name: 'Hotjar', category: 'Session Replay', dataCategories: ['Clickstreams', 'DOM Snapshots'] },
  { pattern: /clarity\.ms/i, name: 'Microsoft Clarity', category: 'Session Replay', dataCategories: ['Mouse Movement', 'Session Replay'] },
  { pattern: /mixpanel\.com|segment\.com|amplitude\.com/i, name: 'Product Telemetry SDK', category: 'Analytics', dataCategories: ['User Actions', 'Session Metadata'] },
  { pattern: /criteo\.com|taboola\.com|outbrain\.com/i, name: 'Ad Retargeting Network', category: 'Advertising', dataCategories: ['Behavioral Profile', 'Third-Party Cookies'] },
  { pattern: /analytics\.tiktok\.com/i, name: 'TikTok Pixel', category: 'Social Pixel', dataCategories: ['Device Fingerprint', 'Conversion Events'] },
];

function compareSemver(a: string, b: string): number {
  const pa = a.split('.').map((n) => parseInt(n, 10) || 0);
  const pb = b.split('.').map((n) => parseInt(n, 10) || 0);
  for (let i = 0; i < 3; i++) {
    const diff = (pa[i] ?? 0) - (pb[i] ?? 0);
    if (diff !== 0) return diff;
  }
  return 0;
}

function extractLibraryInfo(srcUrl: string): { name: string; version: string | null } {
  const lower = srcUrl.toLowerCase();
  const knownNames = ['jquery', 'lodash', 'bootstrap', 'angular', 'handlebars', 'moment', 'axios', 'dompurify', 'react', 'vue', 'chart.js'];
  for (const lib of knownNames) {
    if (lower.includes(lib)) {
      const verMatch = srcUrl.match(/(?:@|\/|-|v)(\d+\.\d+\.\d+)/);
      return { name: lib, version: verMatch ? verMatch[1] : null };
    }
  }
  const cleanFile = srcUrl.split('?')[0].split('/').pop() || 'external-script';
  const verMatch = cleanFile.match(/(\d+\.\d+\.\d+)/);
  return { name: cleanFile.slice(0, 48), version: verMatch ? verMatch[1] : null };
}

export function analyzeHtmlDependencies(html: string | null, pageUrl: string): DependencyAnalysisResult {
  if (!html) {
    return {
      available: false,
      totalExternalResources: 0,
      dependencies: [],
      trackers: [],
      phishingSignals: {
        hasPasswordForm: false,
        crossOriginFormAction: null,
        obfuscatedScriptPatterns: 0,
        permissionRequestHooks: [],
        brandImpersonationHint: null,
        mixedContentCount: 0,
      },
      sbomCycloneDx: {
        bomFormat: 'CycloneDX',
        specVersion: '1.5',
        version: 1,
        metadata: { timestamp: new Date().toISOString(), component: { type: 'application', name: pageUrl } },
        components: [],
      },
      checks: [
        {
          id: 'dep-unavailable',
          module: 'Dependencies',
          label: 'Dependency & Third-Party Script SCA',
          status: 'unavailable',
          detail: 'HTML document could not be fetched for dependency inspection.',
          weight: 0,
        },
      ],
    };
  }

  const base = new URL(pageUrl);
  const dependencies: DependencyFinding[] = [];
  const trackers: TrackerFinding[] = [];
  const seenUrls = new Set<string>();
  const seenTrackers = new Set<string>();
  let mixedContentCount = 0;

  const extractAttrUrls = (regex: RegExp, type: 'script' | 'style' | 'iframe') => {
    let match: RegExpExecArray | null;
    while ((match = regex.exec(html)) !== null) {
      const rawRef = match[1]?.trim();
      if (!rawRef || rawRef.startsWith('data:') || rawRef.startsWith('javascript:')) continue;
      let resolved: URL;
      try {
        resolved = new URL(rawRef, base);
      } catch {
        continue;
      }
      const absUrl = resolved.toString();
      if (seenUrls.has(absUrl)) continue;
      seenUrls.add(absUrl);

      const thirdParty = resolved.hostname !== base.hostname;
      const mixedContent = base.protocol === 'https:' && resolved.protocol === 'http:';
      if (mixedContent) mixedContentCount += 1;

      const trackerSig = TRACKER_SIGNATURES.find((sig) => sig.pattern.test(absUrl));
      if (trackerSig && !seenTrackers.has(trackerSig.name)) {
        seenTrackers.add(trackerSig.name);
        trackers.push({
          name: trackerSig.name,
          domain: resolved.hostname,
          category: trackerSig.category,
          dataCategories: trackerSig.dataCategories,
        });
      }

      const libInfo = extractLibraryInfo(absUrl);
      const vulnRule = KNOWN_VULNERABLE_LIBS.find((r) => r.pkg === libInfo.name);
      let severity: DependencyFinding['severity'] = 'Informational';
      let cveIds: string[] = [];
      let advisory = thirdParty ? `Loaded from external origin ${resolved.hostname}.` : 'First-party asset.';

      if (mixedContent) {
        severity = 'High';
        advisory = `Mixed content: loaded over unencrypted HTTP on an HTTPS page (${resolved.hostname}).`;
      } else if (vulnRule && libInfo.version && compareSemver(libInfo.version, vulnRule.maxSafeVersion) < 0) {
        severity = vulnRule.severity;
        cveIds = vulnRule.cves;
        advisory = vulnRule.advisory;
      } else if (trackerSig) {
        severity = 'Low';
        advisory = `${trackerSig.category} tracker (${trackerSig.name}) receives ${trackerSig.dataCategories.join(', ')}.`;
      }

      let category: DependencyFinding['category'] = 'Other Script';
      if (type === 'style') category = /fonts\.googleapis|use\.typekit/i.test(absUrl) ? 'CDN / Font' : 'CSS Framework';
      else if (type === 'iframe') category = 'External API / Frame';
      else if (trackerSig) category = trackerSig.category === 'Advertising' ? 'Advertising' : 'Analytics / Tracker';
      else if (/cdn|jsdelivr|unpkg|cdnjs|cloudflare/i.test(resolved.hostname)) category = 'CDN / Font';
      else if (libInfo.version || KNOWN_VULNERABLE_LIBS.some((k) => k.pkg === libInfo.name)) category = 'JS Library';

      dependencies.push({
        name: libInfo.name,
        version: libInfo.version,
        category,
        sourceUrl: absUrl,
        thirdParty,
        domain: resolved.hostname,
        severity,
        cveIds,
        advisory,
        mixedContent,
      });
    }
  };

  extractAttrUrls(/<script[^>]+src=["']([^"']+)["']/gi, 'script');
  extractAttrUrls(/<link[^>]+href=["']([^"']+)["']/gi, 'style');
  extractAttrUrls(/<iframe[^>]+src=["']([^"']+)["']/gi, 'iframe');

  // Phishing & suspicious behavior patterns
  const hasPasswordForm = /<input[^>]+type=["']password["']/i.test(html);
  let crossOriginFormAction: string | null = null;
  const formRegex = /<form[^>]+action=["']([^"']+)["']/gi;
  let formMatch: RegExpExecArray | null;
  while ((formMatch = formRegex.exec(html)) !== null) {
    try {
      const actionUrl = new URL(formMatch[1], base);
      if (actionUrl.hostname !== base.hostname) {
        crossOriginFormAction = actionUrl.toString();
        break;
      }
    } catch {
      // ignore invalid form action
    }
  }

  const obfuscatedMatches = html.match(/eval\s*\(|atob\s*\(|String\.fromCharCode\(|document\.write\(/gi);
  const obfuscatedScriptPatterns = obfuscatedMatches ? obfuscatedMatches.length : 0;

  const permissionRequestHooks: string[] = [];
  if (/navigator\.geolocation/i.test(html)) permissionRequestHooks.push('Geolocation');
  if (/navigator\.mediaDevices|getUserMedia/i.test(html)) permissionRequestHooks.push('Camera / Microphone');
  if (/Notification\.requestPermission/i.test(html)) permissionRequestHooks.push('Notifications');
  if (/navigator\.clipboard/i.test(html)) permissionRequestHooks.push('Clipboard');

  let brandImpersonationHint: string | null = null;
  if (hasPasswordForm) {
    const titleMatch = html.match(/<title[^>]*>([^<]+)<\/title>/i);
    const titleText = (titleMatch?.[1] || '').toLowerCase();
    const impersonatedBrands = ['paypal', 'microsoft', 'google', 'apple', 'amazon', 'hdfc', 'sbi', 'icici'];
    for (const b of impersonatedBrands) {
      if (titleText.includes(b) && !base.hostname.toLowerCase().includes(b)) {
        brandImpersonationHint = `Page title mentions "${b}" on unrelated domain ${base.hostname}.`;
        break;
      }
    }
  }

  const vulnDeps = dependencies.filter((d) => d.cveIds.length > 0);
  const checks: CheckItem[] = [];

  checks.push({
    id: 'dep-sca',
    module: 'Dependencies',
    label: 'Software Composition Analysis (SCA / CVEs)',
    status: vulnDeps.some((d) => d.severity === 'Critical' || d.severity === 'High') ? 'fail' : vulnDeps.length > 0 ? 'warn' : 'pass',
    detail:
      vulnDeps.length > 0
        ? `Detected ${vulnDeps.length} vulnerable library version(s): ${vulnDeps.map((d) => `${d.name}@${d.version} (${d.cveIds.join(', ')})`).join('; ')}.`
        : `Inspected ${dependencies.length} external resource(s); no known vulnerable library versions matched.`,
    weight: vulnDeps.some((d) => d.severity === 'Critical') ? -25 : vulnDeps.length > 0 ? -12 : 0,
  });

  checks.push({
    id: 'mixed-content',
    module: 'Dependencies',
    label: 'Mixed Content & Insecure Subresources',
    status: mixedContentCount > 0 ? 'fail' : 'pass',
    detail:
      mixedContentCount > 0
        ? `Found ${mixedContentCount} insecure HTTP resource(s) embedded on an HTTPS page.`
        : 'No insecure HTTP subresources detected.',
    weight: mixedContentCount > 0 ? -15 : 0,
  });

  checks.push({
    id: 'phishing-behavior',
    module: 'Phishing',
    label: 'Credential Harvesting & Login Form Inspection',
    status: brandImpersonationHint || (hasPasswordForm && crossOriginFormAction) ? 'fail' : obfuscatedScriptPatterns > 4 ? 'warn' : 'pass',
    detail: brandImpersonationHint
      ? brandImpersonationHint
      : hasPasswordForm && crossOriginFormAction
        ? `Password form submits credentials to a different origin (${crossOriginFormAction}).`
        : obfuscatedScriptPatterns > 4
          ? `Detected ${obfuscatedScriptPatterns} dynamic script obfuscation pattern(s) (eval/atob/fromCharCode).`
          : 'No cross-origin credential submission or brand mismatch indicators found in HTML.',
    weight: brandImpersonationHint ? -35 : hasPasswordForm && crossOriginFormAction ? -30 : obfuscatedScriptPatterns > 4 ? -10 : 0,
  });

  checks.push({
    id: 'privacy-trackers',
    module: 'Privacy',
    label: 'Third-Party Tracker & Telemetry Exposure',
    status: trackers.length >= 4 ? 'warn' : 'pass',
    detail:
      trackers.length === 0
        ? 'No known third-party tracking SDKs detected in HTML.'
        : `Detected ${trackers.length} third-party tracker(s): ${trackers.map((t) => t.name).join(', ')}.`,
    weight: trackers.length >= 5 ? -8 : trackers.length >= 3 ? -4 : 0,
  });

  const sbomCycloneDx = {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    serialNumber: `urn:uuid:${crypto.randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      tools: [{ vendor: 'WEBGUARD', name: 'WEBGUARD Dependency & SBOM Engine', version: '1.0.0' }],
      component: { type: 'application', name: base.hostname, 'externalReferences': [{ type: 'website', url: pageUrl }] },
    },
    components: dependencies.slice(0, 100).map((d) => ({
      type: 'library',
      name: d.name,
      version: d.version ?? 'unversioned',
      scope: d.thirdParty ? 'external' : 'first-party',
      properties: [
        { name: 'webguard:category', value: d.category },
        { name: 'webguard:origin', value: d.domain },
        { name: 'webguard:severity', value: d.severity },
      ],
    })),
    vulnerabilities: vulnDeps.flatMap((d) =>
      d.cveIds.map((cve) => ({
        id: cve,
        ratings: [{ severity: d.severity.toLowerCase() }],
        description: d.advisory,
        affects: [{ ref: `${d.name}@${d.version ?? 'unknown'}` }],
      }))
    ),
  };

  return {
    available: true,
    totalExternalResources: dependencies.filter((d) => d.thirdParty).length,
    dependencies: dependencies.slice(0, 80),
    trackers,
    phishingSignals: {
      hasPasswordForm,
      crossOriginFormAction,
      obfuscatedScriptPatterns,
      permissionRequestHooks,
      brandImpersonationHint,
      mixedContentCount,
    },
    sbomCycloneDx,
    checks,
  };
}
