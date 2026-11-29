import * as crypto from 'crypto';
import { parseJks, toPem, type KeyEntry, type TrustedKeyEntry } from 'jks-js';
import { parsePEMChain } from './certificateParser';
import { parseKeyFile } from './keyParser';
import { bufToHex } from '../utils/certUtils';
import type { JksEntry, PrivateKeyInfo } from '../types/types';

function isKeyEntry(entry: KeyEntry | TrustedKeyEntry): entry is KeyEntry {
  return 'chain' in entry;
}

function buildPrivateKeyInfo(pem: string): PrivateKeyInfo {
  const parsed = parseKeyFile(Buffer.from(pem, 'utf8'));
  const pkcs8Der = parsed.nodeKey.export({ type: 'pkcs8', format: 'der' }) as Buffer;

  return {
    algorithm: parsed.data.algorithm,
    keySize: parsed.data.keySize,
    namedCurve: parsed.data.namedCurve,
    hex: bufToHex(pkcs8Der),
    pem: parsed.data.pkcs8Pem ?? (parsed.nodeKey.export({ type: 'pkcs8', format: 'pem' }) as string),
  };
}

function publicKeyMatchesCertificate(certificateSpki: string, privateKeyPem: string): boolean {
  const privateKeySpki = crypto.createPublicKey(privateKeyPem).export({
    type: 'spki',
    format: 'der',
  }) as Buffer;
  return certificateSpki.replace(/:/g, '').toUpperCase() === privateKeySpki.toString('hex').toUpperCase();
}

function normalizeJksError(error: unknown): Error {
  const message = error instanceof Error ? error.message : String(error);
  if (/password|checksum|integrity|digest|decrypt/i.test(message)) {
    return new Error('Incorrect JKS password or corrupted keystore.');
  }
  if (/invalid keystore format|unrecognized keystore entry/i.test(message)) {
    return new Error(`Failed to parse JKS keystore: ${message}`);
  }
  return new Error(`Failed to parse JKS keystore: ${message}`);
}

/**
 * Parse a true Java KeyStore (JKS) and return its supported X.509 entries.
 * PKCS#12 input is intentionally rejected here so callers can preserve the
 * existing P12 parser and format-specific behavior.
 */
export async function parseJksKeystore(buffer: Buffer, password: string): Promise<JksEntry[]> {
  let entries: (KeyEntry | TrustedKeyEntry)[];
  try {
    entries = parseJks(buffer, password);
  } catch (error) {
    throw normalizeJksError(error);
  }

  if (entries.length === 0) {
    throw new Error('No supported X.509 entries found in the JKS keystore.');
  }

  let pemEntries: ReturnType<typeof toPem>;
  try {
    pemEntries = toPem(buffer, password);
  } catch (error) {
    throw normalizeJksError(error);
  }

  const results: JksEntry[] = [];
  for (const entry of entries) {
    if (entry.certType !== 'X.509') continue;

    const pemEntry = pemEntries[entry.alias];
    if (!pemEntry) continue;

    try {
      const certificatePem = isKeyEntry(entry) ? pemEntry.cert : pemEntry.ca;
      if (!certificatePem) continue;

      const certificates = await parsePEMChain(certificatePem);
      certificates.forEach(certificate => { certificate.sourceFormat = 'jks'; });

      if (isKeyEntry(entry)) {
        if (!pemEntry.key) continue;
        const privateKey = buildPrivateKeyInfo(pemEntry.key);

        const matchingCertificateIndex = certificates.findIndex(certificate =>
          publicKeyMatchesCertificate(certificate.publicKey.spki, privateKey.pem));
        if (matchingCertificateIndex < 0) {
          throw new Error('Private key does not match any certificate in the entry chain.');
        }

        certificates[matchingCertificateIndex] = {
          ...certificates[matchingCertificateIndex],
          privateKey,
        };
        results.push({ alias: entry.alias, kind: 'private-key', certificates, privateKey });
      } else {
        results.push({ alias: entry.alias, kind: 'trusted-certificate', certificates });
      }
    } catch (error) {
      throw new Error(`Failed to parse JKS entry "${entry.alias}": ${(error as Error).message ?? String(error)}`);
    }
  }

  if (results.length === 0) {
    throw new Error('No supported X.509 entries found in the JKS keystore.');
  }

  return results;
}
