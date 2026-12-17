import dns from 'node:dns/promises';
import net from 'node:net';

export interface SsrfCheckResult {
  safe: boolean;
  parsedUrl?: URL;
  resolvedIps: string[];
  reason?: string;
}

function isPrivateOrReservedIpv4(ip: string): boolean {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return true;
  const [a, b] = parts;
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT 100.64.0.0/10
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local & cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 168) return true; // 192.168.0.0/16
  if (a === 192 && b === 0 && parts[2] === 0) return true; // 192.0.0.0/24
  if (a === 192 && b === 0 && parts[2] === 2) return true; // TEST-NET-1
  if (a === 198 && (b === 18 || b === 19)) return true; // benchmark
  if (a >= 224) return true; // multicast / reserved
  return false;
}

function expandIpv6ToHextets(ip: string): number[] | null {
  const clean = ip.split('%')[0].toLowerCase();
  const [leftRaw, rightRaw] = clean.split('::');
  if (clean.split('::').length > 2) return null;

  const parseSide = (side: string): number[] | null => {
    if (!side) return [];
    const tokens = side.split(':');
    const out: number[] = [];
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i];
      if (tok.includes('.') && i === tokens.length - 1 && net.isIPv4(tok)) {
        const octets = tok.split('.').map(Number);
        out.push((octets[0] << 8) | octets[1]);
        out.push((octets[2] << 8) | octets[3]);
      } else {
        const val = parseInt(tok, 16);
        if (Number.isNaN(val) || val < 0 || val > 0xffff) return null;
        out.push(val);
      }
    }
    return out;
  };

  const left = parseSide(leftRaw);
  const right = rightRaw !== undefined ? parseSide(rightRaw) : [];
  if (!left || !right) return null;

  const total = left.length + right.length;
  if (rightRaw === undefined) {
    return total === 8 ? left : null;
  }
  if (total >= 8) return null;
  return [...left, ...Array(8 - total).fill(0), ...right];
}

export function isPrivateOrReservedIp(ip: string): boolean {
  const normalized = ip.replace(/^\[|\]$/g, '').toLowerCase();
  if (net.isIPv4(normalized)) {
    return isPrivateOrReservedIpv4(normalized);
  }
  if (net.isIPv6(normalized)) {
    const hextets = expandIpv6ToHextets(normalized);
    if (!hextets) return true;

    const allZero = hextets.every((h) => h === 0);
    const isLoopback = hextets.slice(0, 7).every((h) => h === 0) && hextets[7] === 1;
    if (allZero || isLoopback) return true;

    // Link-local fe80::/10, Unique local fc00::/7, Multicast ff00::/8
    if ((hextets[0] & 0xffc0) === 0xfe80) return true;
    if ((hextets[0] & 0xfe00) === 0xfc00) return true;
    if ((hextets[0] & 0xff00) === 0xff00) return true;

    // IPv4-mapped IPv6 ::ffff:0:0/96 or IPv4-compatible ::/96 or NAT64 64:ff9b::/96
    const isV4Mapped = hextets.slice(0, 5).every((h) => h === 0) && hextets[5] === 0xffff;
    const isV4Compat = hextets.slice(0, 6).every((h) => h === 0);
    const isNat64 = hextets[0] === 0x0064 && hextets[1] === 0xff9b && hextets.slice(2, 6).every((h) => h === 0);
    if (isV4Mapped || isV4Compat || isNat64) {
      const v4 = `${(hextets[6] >> 8) & 0xff}.${hextets[6] & 0xff}.${(hextets[7] >> 8) & 0xff}.${hextets[7] & 0xff}`;
      return isPrivateOrReservedIpv4(v4);
    }

    // 6to4 2002::/16 carrying embedded IPv4
    if (hextets[0] === 0x2002) {
      const v4 = `${(hextets[1] >> 8) & 0xff}.${hextets[1] & 0xff}.${(hextets[2] >> 8) & 0xff}.${hextets[2] & 0xff}`;
      return isPrivateOrReservedIpv4(v4);
    }
    return false;
  }
  return true;
}

export async function validateOutboundUrl(rawUrl: string): Promise<SsrfCheckResult> {
  let candidate = rawUrl.trim();
  if (!/^https?:\/\//i.test(candidate)) {
    candidate = `https://${candidate}`;
  }

  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    return { safe: false, resolvedIps: [], reason: 'Invalid URL format.' };
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { safe: false, resolvedIps: [], reason: `Unsupported URL scheme: ${parsed.protocol}` };
  }

  const hostname = parsed.hostname.toLowerCase();
  if (!hostname || hostname === 'localhost' || hostname.endsWith('.local') || hostname.endsWith('.internal')) {
    return { safe: false, parsedUrl: parsed, resolvedIps: [], reason: 'Internal or loopback hostnames are blocked by SSRF policy.' };
  }

  if (net.isIP(hostname.replace(/^\[|\]$/g, ''))) {
    const cleanIp = hostname.replace(/^\[|\]$/g, '');
    if (isPrivateOrReservedIp(cleanIp)) {
      return { safe: false, parsedUrl: parsed, resolvedIps: [cleanIp], reason: 'Private, loopback, or metadata IP addresses are blocked.' };
    }
    return { safe: true, parsedUrl: parsed, resolvedIps: [cleanIp] };
  }

  try {
    const records = await dns.lookup(hostname, { all: true });
    const ips = records.map((r) => r.address);
    if (ips.length === 0) {
      return { safe: false, parsedUrl: parsed, resolvedIps: [], reason: 'DNS resolution returned no IP addresses.' };
    }
    const blockedIp = ips.find((ip) => isPrivateOrReservedIp(ip));
    if (blockedIp) {
      return { safe: false, parsedUrl: parsed, resolvedIps: ips, reason: `Resolved IP (${blockedIp}) belongs to a private or reserved network.` };
    }
    return { safe: true, parsedUrl: parsed, resolvedIps: ips };
  } catch (err) {
    return {
      safe: false,
      parsedUrl: parsed,
      resolvedIps: [],
      reason: `DNS resolution failed: ${err instanceof Error ? err.message : 'unknown error'}`,
    };
  }
}
