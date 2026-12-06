import {
  X509Certificate,
  Pkcs10CertificateRequest,
  cryptoProvider,
  SubjectAlternativeNameExtension,
  BasicConstraintsExtension,
  KeyUsagesExtension,
  KeyUsageFlags,
  ExtendedKeyUsageExtension,
  SubjectKeyIdentifierExtension,
  AuthorityKeyIdentifierExtension,
  CRLDistributionPointsExtension,
  AuthorityInfoAccessExtension,
  TextConverter,
} from '@peculiar/x509';
import { 
  id_ce_authorityKeyIdentifier, 
  id_ce_basicConstraints, 
  id_ce_extKeyUsage, 
  id_ce_keyUsage, 
  id_ce_subjectAltName, 
  id_ce_subjectKeyIdentifier, 
  id_pe_authorityInfoAccess,
  id_ce_cRLDistributionPoints
} from '@peculiar/asn1-x509';
import { id_pe_qcStatements } from '@peculiar/asn1-x509-qualified';
import { Crypto as PeculiarCrypto } from '@peculiar/webcrypto';
import type { CertificateData, CsrData, CertExtension, PublicKeyInfo } from '../types/types';
import { bufToHex, parseDNString } from '../utils/certUtils';
import { EXT_NAMES, EKU_NAMES, SIG_ALG_NAMES } from '../types/oidMaps';
import { QcStatementsExtension } from './qcStatements';
import { parseCertificatePolicies } from './policyParser';

const CERTIFICATE_POLICIES_OID = '2.5.29.32';

// ------------------------------------------------------------------
// Bootstrap @peculiar/webcrypto as the WebCrypto provider for Node.js
// ------------------------------------------------------------------
const cryptoImpl = new PeculiarCrypto();
cryptoProvider.set(cryptoImpl);

// ------------------------------------------------------------------
// Extension parser
// ------------------------------------------------------------------

function parseExtensions(cert: X509Certificate): CertExtension[] {
  const result: CertExtension[] = [];
  for (const ext of cert.extensions) {
    const item: CertExtension = {
      oid: ext.type,
      name: EXT_NAMES[ext.type] ?? ext.type,
      critical: ext.critical,
      value: '',
      raw: bufToHex(ext.rawData),
    };
    try {
      switch (ext.type) {
        case CERTIFICATE_POLICIES_OID: {
          item.value = parseCertificatePolicies(ext.rawData);
          break;
        }
        case id_ce_subjectAltName: { // SAN
          const san = cert.getExtension(SubjectAlternativeNameExtension);
          if (san) {
            item.value = san.names.items
              .map(n => `${n.type.toUpperCase()}: ${n.value}`)
              .join('\n');
          }
          break;
        }
        case id_ce_basicConstraints: { // Basic Constraints
          const bc = cert.getExtension(BasicConstraintsExtension);
          if (bc) {
            item.value = `CA: ${bc.ca}`;
            if (bc.pathLength !== undefined) item.value += `, Path Length: ${bc.pathLength}`;
          }
          break;
        }
        case id_ce_keyUsage: { // Key Usage
          const ku = cert.getExtension(KeyUsagesExtension);
          if (ku) {
            const usages: string[] = [];
            if (ku.usages & KeyUsageFlags.digitalSignature) usages.push('Digital Signature');
            if (ku.usages & KeyUsageFlags.nonRepudiation)   usages.push('Non-Repudiation');
            if (ku.usages & KeyUsageFlags.keyEncipherment)  usages.push('Key Encipherment');
            if (ku.usages & KeyUsageFlags.dataEncipherment) usages.push('Data Encipherment');
            if (ku.usages & KeyUsageFlags.keyAgreement)     usages.push('Key Agreement');
            if (ku.usages & KeyUsageFlags.keyCertSign)      usages.push('Key Cert Sign');
            if (ku.usages & KeyUsageFlags.cRLSign)          usages.push('CRL Sign');
            if (ku.usages & KeyUsageFlags.encipherOnly)     usages.push('Encipher Only');
            if (ku.usages & KeyUsageFlags.decipherOnly)     usages.push('Decipher Only');
            item.value = usages.join(', ');
          }
          break;
        }
        case id_ce_extKeyUsage: { // Extended Key Usage
          const eku = cert.getExtension(ExtendedKeyUsageExtension);
          if (eku) {
            item.value = eku.usages.map(oid => EKU_NAMES[String(oid)] ?? String(oid)).join('\n');
          }
          break;
        }
        case id_ce_subjectKeyIdentifier: { // Subject Key Identifier
          const ski = cert.getExtension(SubjectKeyIdentifierExtension);
          if (ski) item.value = ski.keyId;
          break;
        }
        case id_ce_authorityKeyIdentifier: { // Authority Key Identifier
          const aki = cert.getExtension(AuthorityKeyIdentifierExtension);
          if (aki) {
            const parts: string[] = [];
            if (aki.keyId) parts.push(`Key ID: ${aki.keyId}`);
            if (aki.certId?.serialNumber) parts.push(`Serial: ${aki.certId.serialNumber}`);
            item.value = parts.join('\n') || 'Present';
          }
          break;
        }
        case id_ce_cRLDistributionPoints: { // CRL Distribution Points
          const cdp = cert.getExtension(CRLDistributionPointsExtension);
          if (cdp) {
            const urls: string[] = [];
            for (const point of cdp.distributionPoints) {
              if (point.distributionPoint?.fullName) {
                for (const n of point.distributionPoint.fullName) {
                  // n is asn1-x509 GeneralName; URI is in uniformResourceIdentifier
                  const uri = (n as any).uniformResourceIdentifier ?? (n as any).value;
                  if (uri) urls.push(String(uri));
                }
              }
            }
            item.value = urls.join('\n');
          }
          break;
        }
        case id_pe_authorityInfoAccess: { // Authority Information Access
          const aia = cert.getExtension(AuthorityInfoAccessExtension);
          if (aia) {
            const parts: string[] = [];
            for (const n of aia.ocsp)      parts.push(`OCSP: ${n.value}`);
            for (const n of aia.caIssuers) parts.push(`CA Issuers: ${n.value}`);
            item.value = parts.join('\n');
            item.caIssuerUrls = aia.caIssuers
              .map(n => String(n.value))
              .filter(u => u.startsWith('http://') || u.startsWith('https://'));
          }
          break;
        }
        case id_pe_qcStatements: { // QC Statements (ETSI EN 319 412-5)
          const qcExt = cert.getExtension(QcStatementsExtension);
          item.value = qcExt ? TextConverter.serialize( qcExt.toTextObject()) : ''; //qcExt?.toTextLines() ?? [];
          // item.value = lines.length > 0 ? lines.join('\n') : '(empty)';
          break;
        }
        default:
          item.value = '(see raw hex)';
      }
    } catch {
      item.value = '(parse error — see raw hex)';
    }
    result.push(item);
  }
  return result;
}

// ------------------------------------------------------------------
// Public key info
// ------------------------------------------------------------------

async function buildPublicKeyInfo(cert: X509Certificate): Promise<PublicKeyInfo> {
  const pubKey = cert.publicKey;
  const spki = bufToHex(pubKey.rawData);
  const spkiB64Lines = Buffer.from(pubKey.rawData).toString('base64').match(/.{1,64}/g) ?? [];
  const spkiPem = `-----BEGIN PUBLIC KEY-----\n${spkiB64Lines.join('\n')}\n-----END PUBLIC KEY-----\n`;
  try {
    const cryptoKey = await pubKey.export(cryptoImpl);
    const alg = cryptoKey.algorithm as { name: string; modulusLength?: number; namedCurve?: string };
    const jwk = alg.name.toUpperCase().includes('RSA')
      ? await cryptoImpl.subtle.exportKey('jwk', cryptoKey) as JsonWebKey
      : undefined;
    return {
      algorithm: alg.name,
      keySize: alg.modulusLength,
      namedCurve: alg.namedCurve,
      spki,
      spkiPem,
      modulus: jwk?.n ? bufToHex(Buffer.from(jwk.n, 'base64url')) : undefined,
      publicExponent: jwk?.e ? bufToHex(Buffer.from(jwk.e, 'base64url')) : undefined,
    };
  } catch {
    return { algorithm: 'Unknown', spki, spkiPem };
  }
}

function sigAlgName(signatureAlgorithm: unknown): string {
  // @peculiar/x509 exposes this as a WebCrypto-style algorithm object
  // ({ name: 'RSASSA-PKCS1-v1_5', hash: { name: 'SHA-256' } }), while
  // older versions exposed the ASN.1 algorithm OID under algorithm.value.
  const algorithm = signatureAlgorithm as {
    algorithm?: { value?: string };
    name?: string;
    hash?: { name?: string };
  };
  const oid = algorithm.algorithm?.value ?? '';
  if (SIG_ALG_NAMES[oid]) return SIG_ALG_NAMES[oid];

  const hash = algorithm.hash?.name?.toUpperCase();
  const name = algorithm.name?.toUpperCase();
  if (name === 'RSASSA-PKCS1-V1_5' && hash) return `${hash} with RSA`;
  if (name === 'RSASSA-PSS') return hash ? `${hash} with RSA-PSS` : 'RSASSA-PSS';
  if (name === 'ECDSA' && hash) return `ECDSA with ${hash}`;
  if (name === 'ED25519') return 'Ed25519';
  if (name === 'ED448') return 'Ed448';

  return oid || algorithm.name || 'Unknown';
}

// ------------------------------------------------------------------
// Main exported functions
// ------------------------------------------------------------------

export async function parseCertificate(input: string | Buffer): Promise<CertificateData> {
  let cert: X509Certificate;

  if (typeof input === 'string') {
    const trimmed = input.trim();
    if (trimmed.includes('-----BEGIN CERTIFICATE-----')) {
      const match = trimmed.match(
        /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/
      );
      if (!match) throw new Error('Malformed PEM: could not find certificate block.');
      cert = new X509Certificate(match[0]);
    } else {
      // Possibly base64-encoded DER
      const der = Buffer.from(trimmed.replace(/\s+/g, ''), 'base64');
      cert = new X509Certificate(new Uint8Array(der));
    }
  } else {
    cert = new X509Certificate(new Uint8Array(input));
  }

  const now = new Date();
  const daysRemaining = Math.floor(
    (cert.notAfter.getTime() - now.getTime()) / 86_400_000
  );

  const [sha1, sha256, pubKeyInfo] = await Promise.all([
    cert.getThumbprint('SHA-1', cryptoImpl),
    cert.getThumbprint('SHA-256', cryptoImpl),
    buildPublicKeyInfo(cert),
  ]);

  // Format serial number with colons
  const rawSerial = cert.serialNumber.length % 2 === 0
    ? cert.serialNumber
    : '0' + cert.serialNumber;
  const serialNumber = rawSerial.replace(/(.{2})/g, '$1:').replace(/:$/, '').toUpperCase();

  let isCA = false;
  try {
    const bc = cert.getExtension(BasicConstraintsExtension);
    isCA = bc?.ca ?? false;
  } catch { /* ignore */ }

  return {
    version: ((cert as any).asn?.tbsCertificate?.version ?? 2) + 1,
    serialNumber,
    subject: parseDNString(cert.subject),
    issuer:  parseDNString(cert.issuer),
    validity: {
      notBefore:    cert.notBefore.toISOString(),
      notAfter:     cert.notAfter.toISOString(),
      isExpired:    cert.notAfter < now,
      daysRemaining,
    },
    publicKey: pubKeyInfo,
    signature: {
      algorithm: sigAlgName(cert.signatureAlgorithm),
      value: bufToHex(cert.signature),
    },
    extensions:   parseExtensions(cert),
    fingerprints: {
      sha1:   bufToHex(sha1).toUpperCase(),
      sha256: bufToHex(sha256).toUpperCase(),
    },
    raw:          cert.toString('pem'),
    isCA,
    isSelfSigned: cert.subject === cert.issuer,
  };
}

/** Parse all certificates from a PEM chain, returning them in order. */
export async function parsePEMChain(pem: string): Promise<CertificateData[]> {
  const regex = /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g;
  const blocks = pem.match(regex);
  if (!blocks?.length) throw new Error('No certificate blocks found in the input.');
  return Promise.all(blocks.map(b => parseCertificate(b)));
}

/**
 * Parse the extensions included in a PKCS#10 CSR (from the extensionRequest attribute).
 * Uses the same switch logic as parseExtensions() for certificates.
 */
function parseCsrExtensions(csr: Pkcs10CertificateRequest): CertExtension[] {
  const exts = csr.extensions;
  if (!exts) return [];
  const result: CertExtension[] = [];
  for (const ext of exts) {
    const item: CertExtension = {
      oid: ext.type,
      name: EXT_NAMES[ext.type] ?? ext.type,
      critical: ext.critical,
      value: '',
      raw: bufToHex(ext.rawData),
    };
    try {
      switch (ext.type) {
        case CERTIFICATE_POLICIES_OID: {
          item.value = parseCertificatePolicies(ext.rawData);
          break;
        }
        case id_ce_subjectAltName: {
          const san = new SubjectAlternativeNameExtension(ext.rawData);
          // eslint-disable-next-line @typescript-eslint/no-explicit-any
          item.value = san.names.items.map((n: any) => `${n.type.toUpperCase()}: ${n.value}`).join('\n');
          break;
        }
        case id_ce_keyUsage: {
          const ku = new KeyUsagesExtension(ext.rawData);
          const usages: string[] = [];
          if (ku.usages & KeyUsageFlags.digitalSignature) usages.push('Digital Signature');
          if (ku.usages & KeyUsageFlags.nonRepudiation)   usages.push('Non-Repudiation');
          if (ku.usages & KeyUsageFlags.keyEncipherment)  usages.push('Key Encipherment');
          if (ku.usages & KeyUsageFlags.dataEncipherment) usages.push('Data Encipherment');
          if (ku.usages & KeyUsageFlags.keyAgreement)     usages.push('Key Agreement');
          if (ku.usages & KeyUsageFlags.keyCertSign)      usages.push('Key Cert Sign');
          if (ku.usages & KeyUsageFlags.cRLSign)          usages.push('CRL Sign');
          item.value = usages.join(', ');
          break;
        }
        case id_ce_extKeyUsage: {
          const eku = new ExtendedKeyUsageExtension(ext.rawData);
          // eslint-disable-next-line @typescript-eslint/no-explicit-any
          item.value = eku.usages.map((oid: any) => EKU_NAMES[String(oid)] ?? String(oid)).join('\n');
          break;
        }
        case id_pe_qcStatements: {
          const qcExt = new QcStatementsExtension(ext.rawData);
          item.value = TextConverter.serialize(qcExt.toTextObject());
          break;
        }
        default:
          item.value = '(see raw hex)';
      }
    } catch {
      item.value = '(parse error — see raw hex)';
    }
    result.push(item);
  }
  return result;
}

/**
 * Parse a PKCS#10 Certificate Signing Request from PEM text or raw DER bytes.
 */
/** Normalise a CSR PEM string so @peculiar/x509 can parse it.
 *  Handles CRLF line endings and OpenSSL's legacy "NEW CERTIFICATE REQUEST" header. */
function normaliseCsrPem(raw: string): string {
  // Normalise line endings
  let pem = raw.replace(/\r\n/g, '\n').replace(/\r/g, '\n').trim();
  // OpenSSL (and Windows certreq) sometimes uses the "NEW" variant header
  pem = pem
    .replace(/-----BEGIN NEW CERTIFICATE REQUEST-----/g, '-----BEGIN CERTIFICATE REQUEST-----')
    .replace(/-----END NEW CERTIFICATE REQUEST-----/g,   '-----END CERTIFICATE REQUEST-----');
  return pem;
}

export async function parseCsr(input: string | Buffer): Promise<CsrData> {
  let csr: Pkcs10CertificateRequest;

  if (typeof input === 'string') {
    csr = new Pkcs10CertificateRequest(normaliseCsrPem(input));
  } else {
    const asText = input.toString('utf8').trim();
    if (asText.includes('-----BEGIN')) {
      csr = new Pkcs10CertificateRequest(normaliseCsrPem(asText));
    } else {
      csr = new Pkcs10CertificateRequest(new Uint8Array(input));
    }
  }

  const pubKey = csr.publicKey;
  const spki   = bufToHex(pubKey.rawData);
  const spkiB64Lines = Buffer.from(pubKey.rawData).toString('base64').match(/.{1,64}/g) ?? [];
  const spkiPem = `-----BEGIN PUBLIC KEY-----\n${spkiB64Lines.join('\n')}\n-----END PUBLIC KEY-----\n`;

  let publicKey: PublicKeyInfo = { algorithm: 'Unknown', spki, spkiPem };
  try {
    const cryptoKey = await pubKey.export(cryptoImpl);
    const alg = cryptoKey.algorithm as { name: string; modulusLength?: number; namedCurve?: string };
    const jwk = alg.name.toUpperCase().includes('RSA')
      ? await cryptoImpl.subtle.exportKey('jwk', cryptoKey) as JsonWebKey
      : undefined;
    publicKey = {
      algorithm: alg.name,
      keySize: alg.modulusLength,
      namedCurve: alg.namedCurve,
      spki,
      spkiPem,
      modulus: jwk?.n ? bufToHex(Buffer.from(jwk.n, 'base64url')) : undefined,
      publicExponent: jwk?.e ? bufToHex(Buffer.from(jwk.e, 'base64url')) : undefined,
    };
  } catch { /* use defaults */ }

  const signatureAlgorithm = sigAlgName(csr.signatureAlgorithm);

  return {
    subject:            parseDNString(csr.subject),
    publicKey,
    signature: {
      algorithm: signatureAlgorithm,
      value: bufToHex(csr.signature),
    },
    signatureAlgorithm,
    extensions:         parseCsrExtensions(csr),
    raw:                csr.toString('pem'),
  };
}
