import { jsPDF } from 'jspdf';
import type { FullScanReport } from '../types/webguard';

// Session token kept strictly in JS memory (never localStorage or sessionStorage)
let memoryToken: string | null = null;

export function setAuthToken(token: string | null): void {
  memoryToken = token;
}

export function getAuthToken(): string | null {
  return memoryToken;
}

export async function apiFetch<T>(path: string, options: RequestInit = {}): Promise<T> {
  const headers = new Headers(options.headers);
  if (!headers.has('Content-Type') && options.body) {
    headers.set('Content-Type', 'application/json');
  }
  if (memoryToken) {
    headers.set('Authorization', `Bearer ${memoryToken}`);
  }
  const res = await fetch(path, { ...options, headers });
  const text = await res.text();
  let data: unknown = {};
  try {
    data = text ? JSON.parse(text) : {};
  } catch {
    data = { error: text };
  }
  if (!res.ok) {
    const errMsg = (data as { error?: string })?.error || `Request failed (${res.status})`;
    throw new Error(errMsg);
  }
  return data as T;
}

export function exportScanReportCsv(report: FullScanReport): void {
  const rows = [
    ['Module', 'Check', 'Status', 'Detail'],
    ...report.checks.map((c) => [c.module, c.label, c.status, c.detail.replace(/"/g, '""')]),
  ];
  const header = `WEBGUARD Trust Report\nTarget,${report.finalUrl}\nScore,${report.securityScore}/100\nClassification,${report.classification}\nScannedAt,${report.scannedAt}\n\n`;
  const csv = header + rows.map((r) => r.map((cell) => `"${cell}"`).join(',')).join('\n');
  const blob = new Blob([csv], { type: 'text/csv;charset=utf-8' });
  triggerDownload(blob, `webguard-report-${report.hostname}.csv`);
}

export function exportScanReportPdf(report: FullScanReport): void {
  const doc = new jsPDF({ unit: 'pt', format: 'a4' });
  let y = 48;

  doc.setFontSize(18);
  doc.text('WEBGUARD — Transparent Website Trust Report', 40, y);
  y += 24;

  doc.setFontSize(10);
  doc.text(`Target URL: ${report.finalUrl}`, 40, y);
  y += 16;
  doc.text(`Security Score: ${report.securityScore}/100  |  Classification: ${report.classification}`, 40, y);
  y += 16;
  doc.text(`TLS Valid: ${report.tls.valid ? 'Yes' : 'No'} (${report.tls.protocol ?? 'N/A'})  |  Scanned: ${report.scannedAt}`, 40, y);
  y += 24;

  doc.setFontSize(12);
  doc.text('Technical Verification Findings', 40, y);
  y += 18;
  doc.setFontSize(9);

  for (const c of report.checks) {
    if (y > 760) {
      doc.addPage();
      y = 48;
    }
    const line = `[${c.status.toUpperCase()}] (${c.module}) ${c.label}: ${c.detail}`;
    const wrapped = doc.splitTextToSize(line, 515) as string[];
    doc.text(wrapped, 40, y);
    y += wrapped.length * 12 + 6;
  }

  if (report.aiInsight.summary) {
    if (y > 700) {
      doc.addPage();
      y = 48;
    }
    y += 10;
    doc.setFontSize(12);
    doc.text('AI Threat Intelligence Summary', 40, y);
    y += 16;
    doc.setFontSize(9);
    const wrappedAi = doc.splitTextToSize(report.aiInsight.summary, 515) as string[];
    doc.text(wrappedAi, 40, y);
    y += wrappedAi.length * 12 + 10;
  }

  if (y > 740) {
    doc.addPage();
    y = 48;
  }
  doc.setFontSize(8);
  doc.text(doc.splitTextToSize(`Disclaimer: ${report.trustDisclaimer}`, 515) as string[], 40, y);
  doc.save(`webguard-trust-report-${report.hostname}.pdf`);
}

export function exportSbomJson(report: FullScanReport): void {
  const blob = new Blob([JSON.stringify(report.dependencies.sbomCycloneDx, null, 2)], {
    type: 'application/json;charset=utf-8',
  });
  triggerDownload(blob, `webguard-sbom-${report.hostname}.cdx.json`);
}

function triggerDownload(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}
