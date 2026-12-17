import crypto from 'node:crypto';
import db from '../db.ts';

export interface DownloadScanResult {
  filename: string;
  fileSize: number;
  sha256: string;
  declaredMime: string;
  detectedSignature: string;
  riskLevel: 'Safe' | 'Low Risk' | 'Suspicious' | 'High Risk' | 'Malicious';
  findings: string[];
  virusTotalStatus: string;
  safetyNote: string;
}

const HIGH_RISK_EXTENSIONS = new Set([
  '.exe', '.dll', '.scr', '.bat', '.cmd', '.ps1', '.vbs', '.vbe', '.js', '.jse', '.wsf', '.hta', '.msi', '.com', '.pif', '.jar', '.sh', '.appimage',
]);

const MACRO_EXTENSIONS = new Set(['.docm', '.xlsm', '.pptm', '.dotm']);

function detectMagicBytes(buf: Buffer): string {
  if (buf.length >= 2 && buf[0] === 0x4d && buf[1] === 0x5a) return 'Windows PE Executable (MZ)';
  if (buf.length >= 4 && buf[0] === 0x7f && buf[1] === 0x45 && buf[2] === 0x4c && buf[3] === 0x46) return 'Linux ELF Binary';
  if (buf.length >= 4 && buf[0] === 0x25 && buf[1] === 0x50 && buf[2] === 0x44 && buf[3] === 0x46) return 'PDF Document (%PDF)';
  if (buf.length >= 4 && buf[0] === 0x50 && buf[1] === 0x4b && buf[2] === 0x03 && buf[3] === 0x04) return 'ZIP / OOXML Archive (PK)';
  if (buf.length >= 8 && buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47) return 'PNG Image';
  if (buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) return 'JPEG Image';
  const headText = buf.subarray(0, 256).toString('utf8').trimStart();
  if (/^#!/.test(headText)) return 'Unix Shell / Script Shebang (#!)';
  if (/powershell|invoke-expression|wscript\.shell/i.test(headText)) return 'Script with Execution Commands';
  return 'Generic Binary / Text Stream';
}

export async function inspectDownloadedFile(
  filename: string,
  buffer: Buffer,
  declaredMime = 'application/octet-stream'
): Promise<DownloadScanResult> {
  const sha256 = crypto.createHash('sha256').update(buffer).digest('hex');
  const lowerName = filename.toLowerCase();
  const extMatch = lowerName.match(/(\.[a-z0-9]+)$/);
  const ext = extMatch ? extMatch[1] : '';
  const detectedSignature = detectMagicBytes(buffer);
  const findings: string[] = [];

  let riskScore = 0;

  // Double extension check e.g., report.pdf.exe
  const parts = lowerName.split('.');
  if (parts.length >= 3 && HIGH_RISK_EXTENSIONS.has(`.${parts[parts.length - 1]}`)) {
    findings.push(`Double-extension spoofing detected (${filename}); masquerading as a benign document before an executable extension.`);
    riskScore += 55;
  }

  if (HIGH_RISK_EXTENSIONS.has(ext)) {
    findings.push(`High-risk executable or script file extension (${ext}).`);
    riskScore += 35;
  } else if (MACRO_EXTENSIONS.has(ext)) {
    findings.push(`Macro-enabled Office format (${ext}) can execute embedded VBA macros.`);
    riskScore += 25;
  }

  if (detectedSignature.includes('Windows PE') && ext !== '.exe' && ext !== '.dll' && ext !== '.msi') {
    findings.push(`MIME/Extension mismatch: file contains a Windows PE executable header despite "${ext || 'no'}" extension.`);
    riskScore += 50;
  }
  if (detectedSignature.includes('Linux ELF') && ext === '.pdf') {
    findings.push('File claims to be a PDF but magic bytes indicate a Linux ELF binary.');
    riskScore += 55;
  }

  // Local threat intel SHA-256 check
  const intelMatch = db
    .prepare(`SELECT threat_type, source FROM threat_intel_feeds WHERE active = 1 AND indicator_type = 'sha256' AND indicator = ?`)
    .get(sha256) as { threat_type: string; source: string } | undefined;

  if (intelMatch) {
    findings.push(`SHA-256 hash matched known threat indicator: ${intelMatch.threat_type} (${intelMatch.source}).`);
    riskScore = 100;
  }

  // Optional VirusTotal hash lookup
  let virusTotalStatus = 'Unavailable (VIRUSTOTAL_API_KEY not configured)';
  const vtKey = process.env.VIRUSTOTAL_API_KEY?.trim();
  if (vtKey) {
    try {
      const res = await fetch(`https://www.virustotal.com/api/v3/files/${sha256}`, {
        headers: { 'x-apikey': vtKey },
      });
      if (res.ok) {
        const data = (await res.json()) as {
          data?: { attributes?: { last_analysis_stats?: { malicious?: number; suspicious?: number } } };
        };
        const mal = data.data?.attributes?.last_analysis_stats?.malicious ?? 0;
        const susp = data.data?.attributes?.last_analysis_stats?.suspicious ?? 0;
        virusTotalStatus = `${mal} malicious / ${susp} suspicious detections`;
        if (mal > 0) {
          findings.push(`VirusTotal flagged this SHA-256 hash (${mal} AV engines).`);
          riskScore = 100;
        }
      } else if (res.status === 404) {
        virusTotalStatus = 'Hash not previously indexed by VirusTotal';
      } else {
        virusTotalStatus = `VirusTotal lookup returned HTTP ${res.status}`;
      }
    } catch {
      virusTotalStatus = 'VirusTotal API request failed';
    }
  }

  if (findings.length === 0) {
    findings.push('No executable magic-byte mismatch, double extension, or known malware hash matched.');
  }

  const riskLevel: DownloadScanResult['riskLevel'] =
    riskScore >= 80
      ? 'Malicious'
      : riskScore >= 50
        ? 'High Risk'
        : riskScore >= 25
          ? 'Suspicious'
          : riskScore > 0
            ? 'Low Risk'
            : 'Safe';

  return {
    filename,
    fileSize: buffer.byteLength,
    sha256,
    declaredMime,
    detectedSignature,
    riskLevel,
    findings,
    virusTotalStatus,
    safetyNote: 'Static metadata, magic-byte, and SHA-256 hash inspection completed in memory. File was never executed.',
  };
}
