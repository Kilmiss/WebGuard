import db from '../db.ts';
import { validateOutboundUrl } from './ssrfGuard.ts';
import { analyzeUrl, type CheckItem, type Classification } from './urlEngine.ts';
import { inspectTlsCertificate, type TlsInspectionResult } from './tlsEngine.ts';
import { analyzeHtmlDependencies, type DependencyAnalysisResult } from './dependencyEngine.ts';
import { generateAiThreatInsight, type AiThreatInsight } from './aiThreatEngine.ts';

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
  urlAnalysis: Awaited<ReturnType<typeof analyzeUrl>>['urlAnalysis'];
  tls: TlsInspectionResult;
  dependencies: DependencyAnalysisResult;
  aiInsight: AiThreatInsight;
  trustDisclaimer: string;
}

function computeScoreAndClassification(
  checks: CheckItem[],
  tls: TlsInspectionResult,
  hasInsufficientEvidence: boolean
): { score: number; classification: Classification } {
  let score = 100;
  for (const c of checks) {
    score += c.weight;
  }

  if (tls.available) {
    if (tls.expired || tls.selfSigned || tls.hostnameMismatch) score -= 28;
    else if (!tls.valid) score -= 20;
    else if (tls.weakProtocol || tls.weakCipher) score -= 12;
  } else {
    score -= 10;
  }

  score = Math.max(0, Math.min(100, Math.round(score)));

  if (hasInsufficientEvidence && score >= 60) {
    return { score, classification: 'Unknown / Insufficient Evidence' };
  }

  const anyCriticalFeed = checks.some((c) => c.id === 'reputation-feeds' && c.status === 'fail');
  if (anyCriticalFeed || score < 30) {
    return { score, classification: 'Malicious' };
  }
  if (score < 50) return { score, classification: 'High Risk' };
  if (score < 70) return { score, classification: 'Suspicious' };
  if (score < 88) return { score, classification: 'Low Risk' };

  // Never declare completely safe if key checks could not run
  const unavailableCount = checks.filter((c) => c.status === 'unavailable').length;
  if (unavailableCount >= 3) {
    return { score: Math.min(score, 85), classification: 'Low Risk' };
  }
  return { score, classification: 'Safe' };
}

export async function runFullWebsiteScan(
  rawUrl: string,
  options: { userId?: number | null; includeAi?: boolean; storeHistory?: boolean } = {}
): Promise<FullScanReport> {
  const startedAt = Date.now();
  const ssrf = await validateOutboundUrl(rawUrl);
  if (!ssrf.safe || !ssrf.parsedUrl) {
    throw new Error(ssrf.reason || 'URL failed security validation.');
  }

  const parsedUrl = ssrf.parsedUrl;
  const hostname = parsedUrl.hostname.toLowerCase();

  const [urlBundle, tlsResult] = await Promise.all([
    analyzeUrl(parsedUrl),
    parsedUrl.protocol === 'https:'
      ? inspectTlsCertificate(hostname, parsedUrl.port ? Number(parsedUrl.port) : 443, ssrf.resolvedIps[0])
      : Promise.resolve<TlsInspectionResult>({
          available: false,
          valid: false,
          authorizationError: 'Target uses plaintext HTTP rather than HTTPS.',
          protocol: null,
          cipherName: null,
          cipherBits: null,
          subjectCN: null,
          subjectAltNames: [],
          issuerOrg: null,
          issuerCN: null,
          validFrom: null,
          validTo: null,
          daysRemaining: null,
          expired: false,
          selfSigned: false,
          hostnameMismatch: false,
          weakProtocol: false,
          weakCipher: false,
          fingerprint256: null,
          serialNumber: null,
          chainDepth: 0,
          warnings: ['No TLS encryption: target URL uses HTTP.'],
          trustDistinctionNote: 'Plaintext HTTP provides no transport confidentiality or server identity proof.',
        }),
  ]);

  const depResult = analyzeHtmlDependencies(urlBundle.fetchedHtml, urlBundle.finalUrl);

  const tlsCheck: CheckItem = {
    id: 'tls-cert',
    module: 'TLS',
    label: 'SSL/TLS Certificate & Chain Validation',
    status: !tlsResult.available ? (parsedUrl.protocol === 'http:' ? 'fail' : 'unavailable') : tlsResult.valid ? 'pass' : 'fail',
    detail: !tlsResult.available
      ? tlsResult.warnings[0] || 'TLS handshake could not be completed.'
      : tlsResult.valid
        ? `Valid ${tlsResult.protocol} certificate issued by ${tlsResult.issuerOrg || tlsResult.issuerCN || 'CA'} (${tlsResult.daysRemaining}d remaining).`
        : tlsResult.warnings.join(' '),
    weight: 0,
  };

  const allChecks = [...urlBundle.urlAnalysis.checks, tlsCheck, ...depResult.checks];
  const hasInsufficientEvidence = urlBundle.httpStatus === null && !tlsResult.available && !urlBundle.urlAnalysis.dns.available;
  const { score, classification } = computeScoreAndClassification(allChecks, tlsResult, hasInsufficientEvidence);

  const aiInsight =
    options.includeAi !== false
      ? await generateAiThreatInsight({
          url: urlBundle.finalUrl,
          score,
          classification,
          checks: allChecks,
          tls: tlsResult,
          deps: depResult,
        })
      : {
          available: false,
          summary: 'AI explanation skipped for quick scan.',
          keyRisks: [],
          recommendations: [],
          explainabilityNote: 'Deterministic checks only.',
        };

  const latencyMs = Date.now() - startedAt;
  const scannedAt = new Date().toISOString();

  let savedId: number | null = null;
  if (options.storeHistory !== false) {
    const info = db
      .prepare(
        `INSERT INTO scan_reports (
          user_id, url, hostname, security_score, classification, tls_valid, tls_issuer, tls_protocol,
          tls_days_remaining, checks_json, dependencies_json, trackers_json, headers_json, ai_explanation, latency_ms, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        options.userId ?? null,
        urlBundle.finalUrl,
        hostname,
        score,
        classification,
        tlsResult.valid ? 1 : 0,
        tlsResult.issuerOrg || tlsResult.issuerCN || null,
        tlsResult.protocol,
        tlsResult.daysRemaining,
        JSON.stringify(allChecks),
        JSON.stringify(depResult.dependencies),
        JSON.stringify(depResult.trackers),
        JSON.stringify(urlBundle.urlAnalysis.securityHeaders),
        JSON.stringify(aiInsight),
        latencyMs,
        scannedAt
      );
    savedId = Number(info.lastInsertRowid);

    if (classification === 'High Risk' || classification === 'Malicious' || classification === 'Suspicious') {
      const topReasons = allChecks
        .filter((c) => c.status === 'fail' || c.status === 'warn')
        .slice(0, 3)
        .map((c) => c.detail)
        .join(' ');
      db.prepare(
        `INSERT INTO security_alerts (user_id, origin, severity, category, title, description, evidence_json, status, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, 'open', ?)`
      ).run(
        options.userId ?? null,
        hostname,
        classification === 'Malicious' ? 'Critical' : classification === 'High Risk' ? 'High' : 'Medium',
        'Website Scan Verdict',
        `${classification} website detected: ${hostname}`,
        topReasons || `Security score ${score}/100 triggered automated alert.`,
        JSON.stringify({ scanId: savedId, score, url: urlBundle.finalUrl }),
        scannedAt
      );
    }
  }

  return {
    id: savedId,
    url: urlBundle.urlAnalysis.normalizedUrl,
    finalUrl: urlBundle.finalUrl,
    hostname,
    httpStatus: urlBundle.httpStatus,
    fetchError: urlBundle.fetchError,
    securityScore: score,
    classification,
    latencyMs,
    scannedAt,
    checks: allChecks,
    urlAnalysis: urlBundle.urlAnalysis,
    tls: tlsResult,
    dependencies: depResult,
    aiInsight,
    trustDisclaimer:
      'WEBGUARD scores summarize automated technical checks and threat intelligence signals. They do not represent government certification or a guarantee of 100% safety.',
  };
}
