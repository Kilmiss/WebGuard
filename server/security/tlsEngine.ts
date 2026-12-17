import tls from 'node:tls';

export interface TlsInspectionResult {
  available: boolean;
  valid: boolean;
  authorizationError: string | null;
  protocol: string | null;
  cipherName: string | null;
  cipherBits: number | null;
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

export async function inspectTlsCertificate(hostname: string, port = 443, connectIp?: string): Promise<TlsInspectionResult> {
  return new Promise((resolve) => {
    const warnings: string[] = [];
    let settled = false;

    const finish = (result: TlsInspectionResult) => {
      if (settled) return;
      settled = true;
      resolve(result);
    };

    const socket = tls.connect(
      {
        host: connectIp || hostname,
        port,
        servername: hostname,
        rejectUnauthorized: false,
        timeout: 6000,
      },
      () => {
        try {
          const cert = socket.getPeerCertificate(true);
          const protocol = socket.getProtocol() ?? null;
          const cipher = socket.getCipher();
          const authorized = socket.authorized;
          const authError = socket.authorizationError ? String(socket.authorizationError) : null;

          if (!cert || Object.keys(cert).length === 0) {
            socket.destroy();
            finish({
              available: false,
              valid: false,
              authorizationError: 'No peer certificate presented',
              protocol,
              cipherName: cipher?.name ?? null,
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
              warnings: ['Target did not present an X.509 certificate during TLS handshake.'],
              trustDistinctionNote: 'Certificate inspection failed; encrypted transport could not be verified.',
            });
            return;
          }

          let chainDepth = 1;
          let current = cert as tls.DetailedPeerCertificate;
          const seenFingerprints = new Set<string>([cert.fingerprint256 || '']);
          while (current.issuerCertificate && current.issuerCertificate !== current) {
            const fp = current.issuerCertificate.fingerprint256 || '';
            if (seenFingerprints.has(fp)) break;
            seenFingerprints.add(fp);
            chainDepth += 1;
            current = current.issuerCertificate;
            if (chainDepth > 10) break;
          }

          const validFrom = cert.valid_from ? new Date(cert.valid_from).toISOString() : null;
          const validTo = cert.valid_to ? new Date(cert.valid_to).toISOString() : null;
          const daysRemaining = validTo ? Math.floor((new Date(validTo).getTime() - Date.now()) / 86400000) : null;
          const expired = daysRemaining !== null ? daysRemaining < 0 : false;

          const subjectAltNames = cert.subjectaltname
            ? cert.subjectaltname
                .split(',')
                .map((s) => s.trim().replace(/^DNS:/, ''))
                .slice(0, 25)
            : [];

          const errUpper = (authError ?? '').toUpperCase();
          const selfSigned =
            errUpper.includes('SELF_SIGNED') ||
            errUpper.includes('DEPTH_ZERO_SELF_SIGNED_CERT') ||
            (cert.issuer?.CN && cert.subject?.CN && cert.issuer.CN === cert.subject.CN && chainDepth === 1);
          const hostnameMismatch = errUpper.includes('HOSTNAME') || errUpper.includes('ERR_TLS_CERT_ALTNAME_INVALID');

          const weakProtocol = protocol === 'TLSv1' || protocol === 'TLSv1.1' || protocol === 'SSLv3';
          const cipherName = cipher?.name ?? null;
          const weakCipher = cipherName ? /RC4|DES|3DES|NULL|EXPORT|MD5/i.test(cipherName) : false;

          if (!authorized && authError) {
            warnings.push(`Certificate chain validation failed: ${authError}`);
          }
          if (expired) {
            warnings.push(`Certificate expired ${Math.abs(daysRemaining ?? 0)} days ago.`);
          } else if (daysRemaining !== null && daysRemaining <= 14) {
            warnings.push(`Certificate expires soon (${daysRemaining} days remaining).`);
          }
          if (selfSigned) {
            warnings.push('Certificate appears self-signed and not anchored to a trusted public CA.');
          }
          if (hostnameMismatch) {
            warnings.push(`Certificate hostname does not match ${hostname}.`);
          }
          if (weakProtocol) {
            warnings.push(`Deprecated TLS protocol negotiated (${protocol}); TLS 1.2 or 1.3 is recommended.`);
          }
          if (weakCipher) {
            warnings.push(`Weak cipher suite negotiated (${cipherName}).`);
          }

          socket.end();
          finish({
            available: true,
            valid: authorized && !expired && !weakProtocol && !weakCipher,
            authorizationError: authError,
            protocol,
            cipherName,
            cipherBits: null,
            subjectCN: typeof cert.subject?.CN === 'string' ? cert.subject.CN : null,
            subjectAltNames,
            issuerOrg: typeof cert.issuer?.O === 'string' ? cert.issuer.O : null,
            issuerCN: typeof cert.issuer?.CN === 'string' ? cert.issuer.CN : null,
            validFrom,
            validTo,
            daysRemaining,
            expired,
            selfSigned: Boolean(selfSigned),
            hostnameMismatch,
            weakProtocol,
            weakCipher,
            fingerprint256: cert.fingerprint256 ?? null,
            serialNumber: cert.serialNumber ?? null,
            chainDepth,
            warnings,
            trustDistinctionNote:
              'A valid SSL/TLS certificate confirms encrypted transport and domain control at issuance, NOT that the site is safe from phishing, malware, or malicious scripts.',
          });
        } catch (err) {
          socket.destroy();
          finish({
            available: false,
            valid: false,
            authorizationError: err instanceof Error ? err.message : 'TLS inspection error',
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
            warnings: ['Unable to parse TLS certificate details.'],
            trustDistinctionNote: 'TLS validation could not be completed.',
          });
        }
      }
    );

    socket.on('timeout', () => {
      socket.destroy();
      finish({
        available: false,
        valid: false,
        authorizationError: 'TLS connection timed out after 6000ms',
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
        warnings: ['TLS handshake timed out on port 443.'],
        trustDistinctionNote: 'TLS check unavailable due to timeout.',
      });
    });

    socket.on('error', (err) => {
      socket.destroy();
      finish({
        available: false,
        valid: false,
        authorizationError: err.message,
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
        warnings: [`TLS connection failed: ${err.message}`],
        trustDistinctionNote: 'TLS check could not establish an encrypted connection on port 443.',
      });
    });
  });
}
