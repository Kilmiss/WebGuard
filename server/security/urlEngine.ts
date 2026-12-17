import dns from 'node:dns/promises';
import net from 'node:net';
import db from '../db.ts';
import { validateOutboundUrl } from './ssrfGuard.ts';

export type Classification =
  | 'Safe'
  | 'Low Risk'
  | 'Suspicious'
  | 'High Risk'
  | 'Malicious'
  | 'Unknown / Insufficient Evidence';

export interface CheckItem {
  id: string;
  module: 'URL' | 'DNS' | 'TLS' | 'Headers' | 'Reputation' | 'Dependencies' | 'Phishing' | 'Privacy';
  label: string;
  status: 'pass' | 'warn' | 'fail' | 'unavailable';
  detail: string;
  weight: number;
}

export interface RedirectHop {
  step: number;
  url: string;
  status: number;
  crossOrigin: boolean;
}

export interface UrlAnalysisResult {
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
  redirects: RedirectHop[];
  securityHeaders: Record<string, string | null>;
  threatIntel: {
    localFeedMatch: { indicator: string; threatType: string; source: string } | null;
    urlhausStatus: 'clean' | 'malicious' | 'unavailable';
    urlhausDetail: string;
    safeBrowsingStatus: 'clean' | 'malicious' | 'unavailable';
    safeBrowsingDetail: string;
    virusTotalStatus: 'clean' | 'malicious' | 'unavailable';
    virusTotalDetail: string;
  };
  checks: CheckItem[];
}

const KNOWN_BRANDS = [
  'google.com',
  'microsoft.com',
  'apple.com',
  'amazon.com',
  'paypal.com',
  'github.com',
  'netflix.com',
  'facebook.com',
  'instagram.com',
  'linkedin.com',
  'dropbox.com',
  'chase.com',
  'sbi.co.in',
  'hdfcbank.com',
  'icicibank.com',
  'npci.org.in',
  'uidai.gov.in',
  'incometax.gov.in',
];

const URL_SHORTENERS = new Set([
  'bit.ly',
  'tinyurl.com',
  't.co',
  'goo.gl',
  'ow.ly',
  'is.gd',
  'buff.ly',
  'rb.gy',
  'cutt.ly',
  'shorturl.at',
]);

const SUSPICIOUS_KEYWORDS = [
  'login',
  'signin',
  'verify',
  'update-kyc',
  'kyc',
  'wallet',
  'secure-account',
  'password-reset',
  'suspended',
  'unlock',
  'confirm-identity',
  'banking',
];

function levenshtein(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  const dp: number[][] = Array.from({ length: m + 1 }, () => Array(n + 1).fill(0));
  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
    }
  }
  return dp[m][n];
}

function getRegistrableDomain(hostname: string): string {
  const clean = hostname.toLowerCase().replace(/^www\./, '');
  const parts = clean.split('.');
  if (parts.length <= 2) return clean;
  const lastTwo = parts.slice(-2).join('.');
  if (['co.in', 'co.uk', 'org.in', 'gov.in', 'com.au', 'co.jp'].includes(lastTwo) && parts.length >= 3) {
    return parts.slice(-3).join('.');
  }
  return lastTwo;
}

function detectTyposquatting(hostname: string): { brand: string; distance: number } | null {
  const regDomain = getRegistrableDomain(hostname);
  const hostSld = regDomain.split('.')[0];
  for (const brand of KNOWN_BRANDS) {
    if (regDomain === brand) return null;
    const brandSld = brand.split('.')[0];
    const dist = levenshtein(regDomain, brand);
    const sldDist = levenshtein(hostSld, brandSld);
    if ((dist > 0 && dist <= 2) || (sldDist > 0 && sldDist <= 1 && brandSld.length >= 5)) {
      return { brand, distance: Math.min(dist, sldDist) };
    }
    if (regDomain.includes(brandSld) && regDomain !== brand && brandSld.length >= 5) {
      return { brand, distance: 1 };
    }
  }
  return null;
}

async function fetchRdap(domain: string): Promise<UrlAnalysisResult['rdap']> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 3500);
  try {
    const res = await fetch(`https://rdap.org/domain/${encodeURIComponent(domain)}`, {
      signal: controller.signal,
      headers: { Accept: 'application/rdap+json, application/json' },
    });
    if (!res.ok) {
      return {
        available: false,
        registeredAt: null,
        domainAgeDays: null,
        registrar: null,
        note: `RDAP registry returned HTTP ${res.status} for ${domain}.`,
      };
    }
    const data = (await res.json()) as {
      events?: Array<{ eventAction?: string; eventDate?: string }>;
      entities?: Array<{ roles?: string[]; vcardArray?: unknown[] }>;
    };
    const regEvent = data.events?.find((e) => e.eventAction === 'registration');
    const registeredAt = regEvent?.eventDate ?? null;
    const domainAgeDays = registeredAt
      ? Math.max(0, Math.floor((Date.now() - new Date(registeredAt).getTime()) / 86400000))
      : null;

    let registrar: string | null = null;
    const regEntity = data.entities?.find((ent) => ent.roles?.includes('registrar'));
    if (regEntity && Array.isArray(regEntity.vcardArray) && Array.isArray(regEntity.vcardArray[1])) {
      for (const item of regEntity.vcardArray[1] as unknown[][]) {
        if (Array.isArray(item) && item[0] === 'fn' && typeof item[3] === 'string') {
          registrar = item[3];
          break;
        }
      }
    }

    return {
      available: registeredAt !== null,
      registeredAt,
      domainAgeDays,
      registrar,
      note: registeredAt ? 'Verified via public RDAP registration record.' : 'RDAP response lacked a registration timestamp.',
    };
  } catch (err) {
    return {
      available: false,
      registeredAt: null,
      domainAgeDays: null,
      registrar: null,
      note: `RDAP lookup unavailable (${err instanceof Error ? err.message : 'network error'}).`,
    };
  } finally {
    clearTimeout(timer);
  }
}

async function checkExternalFeeds(targetUrl: string, hostname: string): Promise<UrlAnalysisResult['threatIntel']> {
  const regDomain = getRegistrableDomain(hostname);
  const localRow = db
    .prepare(
      `SELECT indicator, threat_type, source FROM threat_intel_feeds
       WHERE active = 1 AND (indicator = ? OR indicator = ? OR indicator = ?)
       LIMIT 1`
    )
    .get(targetUrl, hostname, regDomain) as { indicator: string; threat_type: string; source: string } | undefined;

  let urlhausStatus: 'clean' | 'malicious' | 'unavailable' = 'unavailable';
  let urlhausDetail = 'URLhaus check unavailable.';
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 3000);
    const res = await fetch('https://urlhaus-api.abuse.ch/v1/url/', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ url: targetUrl }).toString(),
      signal: controller.signal,
    });
    clearTimeout(timer);
    if (res.ok) {
      const json = (await res.json()) as { query_status?: string; threat?: string };
      if (json.query_status === 'ok') {
        urlhausStatus = 'malicious';
        urlhausDetail = `Listed on URLhaus (${json.threat || 'malware distribution'}).`;
      } else if (json.query_status === 'no_results') {
        urlhausStatus = 'clean';
        urlhausDetail = 'No active entry found in URLhaus feed.';
      } else {
        urlhausDetail = `URLhaus returned status: ${json.query_status ?? 'unknown'}.`;
      }
    } else {
      urlhausDetail = `URLhaus API returned HTTP ${res.status}.`;
    }
  } catch {
    urlhausStatus = 'unavailable';
    urlhausDetail = 'URLhaus network check unavailable in current runtime.';
  }

  let safeBrowsingStatus: 'clean' | 'malicious' | 'unavailable' = 'unavailable';
  let safeBrowsingDetail = 'Google Safe Browsing API unavailable (GOOGLE_SAFE_BROWSING_API_KEY not configured).';
  const gsbKey = process.env.GOOGLE_SAFE_BROWSING_API_KEY?.trim();
  if (gsbKey) {
    try {
      const res = await fetch(`https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(gsbKey)}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          client: { clientId: 'webguard', clientVersion: '1.0.0' },
          threatInfo: {
            threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION'],
            platformTypes: ['ANY_PLATFORM'],
            threatEntryTypes: ['URL'],
            threatEntries: [{ url: targetUrl }],
          },
        }),
      });
      if (res.ok) {
        const data = (await res.json()) as { matches?: Array<{ threatType: string }> };
        if (data.matches && data.matches.length > 0) {
          safeBrowsingStatus = 'malicious';
          safeBrowsingDetail = `Google Safe Browsing flagged: ${data.matches.map((m) => m.threatType).join(', ')}.`;
        } else {
          safeBrowsingStatus = 'clean';
          safeBrowsingDetail = 'No matches in Google Safe Browsing threat lists.';
        }
      } else {
        safeBrowsingDetail = `Google Safe Browsing API returned HTTP ${res.status}.`;
      }
    } catch {
      safeBrowsingDetail = 'Google Safe Browsing request failed.';
    }
  }

  let virusTotalStatus: 'clean' | 'malicious' | 'unavailable' = 'unavailable';
  let virusTotalDetail = 'VirusTotal API unavailable (VIRUSTOTAL_API_KEY not configured).';
  const vtKey = process.env.VIRUSTOTAL_API_KEY?.trim();
  if (vtKey) {
    try {
      const urlId = Buffer.from(targetUrl).toString('base64url');
      const res = await fetch(`https://www.virustotal.com/api/v3/urls/${urlId}`, {
        headers: { 'x-apikey': vtKey },
      });
      if (res.ok) {
        const data = (await res.json()) as {
          data?: { attributes?: { last_analysis_stats?: { malicious?: number; suspicious?: number } } };
        };
        const stats = data.data?.attributes?.last_analysis_stats;
        const mal = stats?.malicious ?? 0;
        const susp = stats?.suspicious ?? 0;
        if (mal > 0 || susp > 1) {
          virusTotalStatus = 'malicious';
          virusTotalDetail = `VirusTotal engines flagged ${mal} malicious and ${susp} suspicious.`;
        } else {
          virusTotalStatus = 'clean';
          virusTotalDetail = 'VirusTotal analysis reported 0 malicious detections.';
        }
      } else {
        virusTotalDetail = `VirusTotal API returned HTTP ${res.status}.`;
      }
    } catch {
      virusTotalDetail = 'VirusTotal API request failed.';
    }
  }

  return {
    localFeedMatch: localRow
      ? { indicator: localRow.indicator, threatType: localRow.threat_type, source: localRow.source }
      : null,
    urlhausStatus,
    urlhausDetail,
    safeBrowsingStatus,
    safeBrowsingDetail,
    virusTotalStatus,
    virusTotalDetail,
  };
}

export async function analyzeUrl(parsedUrl: URL): Promise<{
  urlAnalysis: UrlAnalysisResult;
  fetchedHtml: string | null;
  finalUrl: string;
  httpStatus: number | null;
  fetchError: string | null;
}> {
  const normalizedUrl = parsedUrl.toString();
  const hostname = parsedUrl.hostname.toLowerCase();
  const regDomain = getRegistrableDomain(hostname);
  const isIpBased = net.isIP(hostname.replace(/^\[|\]$/g, '')) !== 0;
  const hasPunycodeOrUnicode = hostname.includes('xn--') || /[^\x00-\x7F]/.test(hostname);
  const isUrlShortener = URL_SHORTENERS.has(hostname) || URL_SHORTENERS.has(regDomain);
  const typosquattingMatch = isIpBased ? null : detectTyposquatting(hostname);
  const subdomainParts = hostname.split('.');
  const suspiciousSubdomains = !isIpBased && subdomainParts.length >= 4;
  const hasEmbeddedCredentials = Boolean(parsedUrl.username || parsedUrl.password);

  const suspiciousParams: string[] = [];
  const lowerFull = normalizedUrl.toLowerCase();
  for (const kw of SUSPICIOUS_KEYWORDS) {
    if (lowerFull.includes(kw)) suspiciousParams.push(kw);
  }
  for (const [key, val] of parsedUrl.searchParams.entries()) {
    if (/redirect|next|url|return|token|auth/i.test(key) && /^https?:\/\//i.test(val)) {
      suspiciousParams.push(`open-redirect-param:${key}`);
    }
  }

  // DNS records
  let dnsAvailable = false;
  let aRecords: string[] = [];
  let mxRecords: string[] = [];
  let hasSpf = false;
  let hasDmarc = false;
  if (!isIpBased) {
    try {
      const [aRes, mxRes, txtRes, dmarcRes] = await Promise.allSettled([
        dns.resolve4(hostname),
        dns.resolveMx(regDomain),
        dns.resolveTxt(regDomain),
        dns.resolveTxt(`_dmarc.${regDomain}`),
      ]);
      if (aRes.status === 'fulfilled') {
        aRecords = aRes.value.slice(0, 8);
        dnsAvailable = true;
      }
      if (mxRes.status === 'fulfilled') {
        mxRecords = mxRes.value.map((m) => m.exchange).slice(0, 5);
      }
      if (txtRes.status === 'fulfilled') {
        hasSpf = txtRes.value.some((chunks) => chunks.join('').toLowerCase().includes('v=spf1'));
      }
      if (dmarcRes.status === 'fulfilled') {
        hasDmarc = dmarcRes.value.some((chunks) => chunks.join('').toLowerCase().includes('v=dmarc1'));
      }
    } catch {
      dnsAvailable = false;
    }
  }

  // Parallel RDAP + Threat Intel
  const [rdap, threatIntel] = await Promise.all([
    isIpBased
      ? Promise.resolve({
          available: false,
          registeredAt: null,
          domainAgeDays: null,
          registrar: null,
          note: 'RDAP domain registration does not apply to raw IP URLs.',
        })
      : fetchRdap(regDomain),
    checkExternalFeeds(normalizedUrl, hostname),
  ]);

  // Manual redirect-following HTTP fetch with SSRF guard at each hop
  const redirects: RedirectHop[] = [];
  let currentUrl = normalizedUrl;
  let finalUrl = normalizedUrl;
  let httpStatus: number | null = null;
  let fetchError: string | null = null;
  let fetchedHtml: string | null = null;
  const securityHeaders: Record<string, string | null> = {
    'strict-transport-security': null,
    'content-security-policy': null,
    'x-content-type-options': null,
    'x-frame-options': null,
    'referrer-policy': null,
    'permissions-policy': null,
  };

  for (let hop = 0; hop < 6; hop++) {
    const hopCheck = await validateOutboundUrl(currentUrl);
    if (!hopCheck.safe) {
      fetchError = `Redirect hop blocked by SSRF guard: ${hopCheck.reason}`;
      break;
    }
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 6000);
    try {
      const res = await fetch(currentUrl, {
        method: 'GET',
        redirect: 'manual',
        signal: controller.signal,
        headers: {
          'User-Agent': 'WEBGUARD-Security-Scanner/1.0 (+https://webguard.local)',
          Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
        },
      });
      clearTimeout(timer);
      httpStatus = res.status;
      finalUrl = currentUrl;

      if (res.status >= 300 && res.status < 400) {
        const location = res.headers.get('location');
        if (!location) break;
        const resolvedNext = new URL(location, currentUrl).toString();
        const prevOrigin = new URL(currentUrl).origin;
        const nextOrigin = new URL(resolvedNext).origin;
        redirects.push({
          step: hop + 1,
          url: resolvedNext,
          status: res.status,
          crossOrigin: prevOrigin !== nextOrigin,
        });
        currentUrl = resolvedNext;
        continue;
      }

      for (const h of Object.keys(securityHeaders)) {
        securityHeaders[h] = res.headers.get(h);
      }

      const contentType = res.headers.get('content-type') ?? '';
      if (contentType.includes('text/html') || contentType.includes('application/xhtml+xml') || contentType === '') {
        const buf = await res.arrayBuffer();
        const capped = buf.byteLength > 1500000 ? buf.slice(0, 1500000) : buf;
        fetchedHtml = new TextDecoder('utf-8', { fatal: false }).decode(capped);
      }
      break;
    } catch (err) {
      clearTimeout(timer);
      fetchError = err instanceof Error ? err.message : 'HTTP fetch failed';
      break;
    }
  }

  const checks: CheckItem[] = [];

  checks.push({
    id: 'url-protocol',
    module: 'URL',
    label: 'Transport Protocol (HTTPS)',
    status: parsedUrl.protocol === 'https:' ? 'pass' : 'fail',
    detail:
      parsedUrl.protocol === 'https:'
        ? 'Uses HTTPS encrypted transport.'
        : 'Uses unencrypted HTTP; traffic can be intercepted or tampered with.',
    weight: parsedUrl.protocol === 'https:' ? 0 : -22,
  });

  checks.push({
    id: 'url-ip-host',
    module: 'URL',
    label: 'Domain vs Raw IP Host',
    status: isIpBased ? 'fail' : 'pass',
    detail: isIpBased ? 'URL targets a raw IP address instead of a verifiable domain name.' : 'Uses a standard domain hostname.',
    weight: isIpBased ? -20 : 0,
  });

  checks.push({
    id: 'url-homograph',
    module: 'URL',
    label: 'IDN Homograph & Unicode Spoof Check',
    status: hasPunycodeOrUnicode ? 'fail' : 'pass',
    detail: hasPunycodeOrUnicode
      ? 'Hostname contains Punycode (xn--) or non-ASCII characters often abused in homograph phishing.'
      : 'Pure ASCII hostname without Punycode indicators.',
    weight: hasPunycodeOrUnicode ? -25 : 0,
  });

  checks.push({
    id: 'url-typosquat',
    module: 'URL',
    label: 'Typosquatting & Lookalike Domain Analysis',
    status: typosquattingMatch ? 'fail' : 'pass',
    detail: typosquattingMatch
      ? `Hostname closely resembles protected brand "${typosquattingMatch.brand}" (edit distance ${typosquattingMatch.distance}).`
      : 'No lookalike match against monitored brand domains.',
    weight: typosquattingMatch ? -30 : 0,
  });

  checks.push({
    id: 'url-shortener-subs',
    module: 'URL',
    label: 'URL Structure, Subdomains & Credentials',
    status: hasEmbeddedCredentials || isUrlShortener ? 'fail' : suspiciousSubdomains || suspiciousParams.length > 0 ? 'warn' : 'pass',
    detail: hasEmbeddedCredentials
      ? 'URL embeds username/password credentials, a classic deceptive link technique.'
      : isUrlShortener
        ? 'URL uses a link shortener that obscures the final destination.'
        : suspiciousParams.length > 0
          ? `Detected sensitive/redirect indicators in URL: ${suspiciousParams.join(', ')}.`
          : suspiciousSubdomains
            ? 'Deep subdomain nesting detected (4+ labels).'
            : 'Clean URL structure with no embedded credentials or shorteners.',
    weight: hasEmbeddedCredentials ? -25 : isUrlShortener ? -15 : suspiciousParams.length > 0 ? -10 : suspiciousSubdomains ? -5 : 0,
  });

  checks.push({
    id: 'dns-auth',
    module: 'DNS',
    label: 'DNS & Email Authentication (SPF/DMARC)',
    status: !dnsAvailable && !isIpBased ? 'unavailable' : hasSpf && hasDmarc ? 'pass' : 'warn',
    detail: !dnsAvailable
      ? 'DNS A/TXT records could not be resolved.'
      : `Resolved ${aRecords.length} A record(s). SPF: ${hasSpf ? 'Present' : 'Missing'}, DMARC: ${hasDmarc ? 'Present' : 'Missing'}.`,
    weight: !dnsAvailable ? -5 : hasSpf && hasDmarc ? 0 : -4,
  });

  checks.push({
    id: 'rdap-age',
    module: 'DNS',
    label: 'RDAP Domain Age & Registration',
    status: !rdap.available ? 'unavailable' : (rdap.domainAgeDays ?? 999) < 30 ? 'fail' : (rdap.domainAgeDays ?? 999) < 180 ? 'warn' : 'pass',
    detail: !rdap.available
      ? rdap.note
      : `Registered ${rdap.registeredAt?.slice(0, 10)} (${rdap.domainAgeDays} days old)${rdap.registrar ? ` via ${rdap.registrar}` : ''}.`,
    weight: !rdap.available ? 0 : (rdap.domainAgeDays ?? 999) < 30 ? -22 : (rdap.domainAgeDays ?? 999) < 180 ? -10 : 0,
  });

  const crossOriginRedirects = redirects.filter((r) => r.crossOrigin).length;
  checks.push({
    id: 'redirect-chain',
    module: 'URL',
    label: 'Redirect Chain Analysis',
    status: crossOriginRedirects > 1 || redirects.length > 3 ? 'warn' : 'pass',
    detail:
      redirects.length === 0
        ? 'No HTTP redirects observed.'
        : `Observed ${redirects.length} redirect hop(s), ${crossOriginRedirects} cross-origin.`,
    weight: crossOriginRedirects > 1 ? -12 : redirects.length > 3 ? -8 : 0,
  });

  const missingSecHeaders = Object.entries(securityHeaders)
    .filter(([, val]) => !val)
    .map(([k]) => k);
  checks.push({
    id: 'http-sec-headers',
    module: 'Headers',
    label: 'HTTP Security Headers (HSTS, CSP, Frame Guard)',
    status: httpStatus === null ? 'unavailable' : missingSecHeaders.length <= 2 ? 'pass' : missingSecHeaders.length <= 4 ? 'warn' : 'fail',
    detail:
      httpStatus === null
        ? `Header inspection unavailable (${fetchError ?? 'unreachable'}).`
        : missingSecHeaders.length === 0
          ? 'All 6 core security headers are configured.'
          : `Missing security headers: ${missingSecHeaders.join(', ')}.`,
    weight: httpStatus === null ? 0 : missingSecHeaders.length > 4 ? -12 : missingSecHeaders.length > 2 ? -6 : 0,
  });

  const anyMaliciousFeed =
    Boolean(threatIntel.localFeedMatch) ||
    threatIntel.urlhausStatus === 'malicious' ||
    threatIntel.safeBrowsingStatus === 'malicious' ||
    threatIntel.virusTotalStatus === 'malicious';
  checks.push({
    id: 'reputation-feeds',
    module: 'Reputation',
    label: 'Threat Intelligence & Malicious URL Feeds',
    status: anyMaliciousFeed
      ? 'fail'
      : threatIntel.urlhausStatus === 'unavailable' &&
          threatIntel.safeBrowsingStatus === 'unavailable' &&
          threatIntel.virusTotalStatus === 'unavailable'
        ? 'unavailable'
        : 'pass',
    detail: threatIntel.localFeedMatch
      ? `Matched local threat feed: ${threatIntel.localFeedMatch.threatType} (${threatIntel.localFeedMatch.source}).`
      : anyMaliciousFeed
        ? [threatIntel.urlhausDetail, threatIntel.safeBrowsingDetail, threatIntel.virusTotalDetail].join(' ')
        : `Local feed clean. External feeds: ${threatIntel.urlhausDetail}`,
    weight: anyMaliciousFeed ? -60 : 0,
  });

  return {
    urlAnalysis: {
      normalizedUrl,
      hostname,
      protocol: parsedUrl.protocol,
      isIpBased,
      hasPunycodeOrUnicode,
      isUrlShortener,
      typosquattingMatch,
      suspiciousSubdomains,
      suspiciousParams,
      hasEmbeddedCredentials,
      dns: {
        available: dnsAvailable,
        aRecords,
        mxRecords,
        hasSpf,
        hasDmarc,
      },
      rdap,
      redirects,
      securityHeaders,
      threatIntel,
      checks,
    },
    fetchedHtml,
    finalUrl,
    httpStatus,
    fetchError,
  };
}
