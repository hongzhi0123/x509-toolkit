import * as crypto from 'crypto';
import * as fs from 'fs';
import * as path from 'path';
import { parseJksKeystore } from '../parsers/jksParser';

const fixturesDir = path.join(__dirname, 'fixtures');
const password = 'changeit';

function readFixture(name: string): Buffer {
  return fs.readFileSync(path.join(fixturesDir, name));
}

describe('parseJksKeystore', () => {
  it('parses trusted certificate entries and preserves aliases', async () => {
    const entries = await parseJksKeystore(readFixture('jks-truststore.jks'), password);

    expect(entries).toHaveLength(2);
    expect(entries.every(entry => entry.kind === 'trusted-certificate')).toBe(true);
    expect(entries.map(entry => entry.alias)).toEqual([
      'trusted-server',
      'trusted-server-copy',
    ]);
    expect(entries.every(entry => entry.certificates.length === 1)).toBe(true);
    expect(entries.every(entry => entry.certificates[0].sourceFormat === 'jks')).toBe(true);
    expect(entries.map(entry => entry.certificates[0].subject.commonName)).toEqual([
      'JKS Server',
      'JKS Server',
    ]);
    expect(entries.every(entry => entry.privateKey === undefined)).toBe(true);
  });

  it('parses a private-key entry and attaches normalized key information to the leaf', async () => {
    const entries = await parseJksKeystore(readFixture('jks-private.jks'), password);
    const [entry] = entries;

    expect(entries).toHaveLength(1);
    expect(entry.alias).toBe('server');
    expect(entry.kind).toBe('private-key');
    expect(entry.certificates).toHaveLength(1);
    expect(entry.certificates[0].subject.commonName).toBe('JKS Server');
    expect(entry.certificates[0].sourceFormat).toBe('jks');
    expect(entry.privateKey?.algorithm).toBe('RSA');
    expect(entry.privateKey?.pem).toContain('-----BEGIN PRIVATE KEY-----');
    expect(entry.certificates[0].privateKey).toEqual(entry.privateKey);

    const certificateSpki = Buffer.from(
      entry.certificates[0].publicKey.spki.replace(/:/g, ''),
      'hex',
    );
    const privateKeySpki = crypto.createPublicKey(entry.privateKey!.pem).export({
      type: 'spki',
      format: 'der',
    }) as Buffer;
    expect(privateKeySpki.equals(certificateSpki)).toBe(true);
  });

  it('preserves leaf-first certificate order for a private-key chain', async () => {
    const entries = await parseJksKeystore(readFixture('jks-private-chain.jks'), password);
    const entry = entries.find(candidate => candidate.alias === 'server');

    expect(entry?.kind).toBe('private-key');
    expect(entry?.certificates.map(certificate => certificate.subject.commonName)).toEqual([
      'JKS Chain Leaf',
      'JKS Chain Root',
    ]);
    expect(entry?.certificates.every(certificate => certificate.sourceFormat === 'jks')).toBe(true);
    expect(entry?.certificates[0].privateKey).toEqual(entry?.privateKey);
    expect(entry?.certificates[1].privateKey).toBeUndefined();
  });

  it('parses a mixed keystore with private-key and trusted-certificate aliases', async () => {
    const entries = await parseJksKeystore(readFixture('jks-multi-entry.jks'), password);

    expect(new Set(entries.map(entry => entry.alias))).toEqual(new Set([
      'server',
      'trusted-server',
      'trusted-server-copy',
    ]));
    expect(entries.find(entry => entry.alias === 'server')?.kind).toBe('private-key');
    expect(entries
      .filter(entry => entry.alias !== 'server')
      .every(entry => entry.kind === 'trusted-certificate'))
      .toBe(true);
    expect(entries.find(entry => entry.alias === 'server')?.privateKey).toBeDefined();
    expect(entries
      .filter(entry => entry.alias !== 'server')
      .every(entry => entry.privateKey === undefined))
      .toBe(true);
    expect(entries.find(entry => entry.alias === 'trusted-server')?.certificates[0].subject.commonName)
      .toBe('JKS Multi Server');
    expect(entries.find(entry => entry.alias === 'trusted-server-copy')?.certificates[0].subject.commonName)
      .toBe('JKS Trusted Client');
  });

  it('rejects an incorrect password without exposing key material', async () => {
    await expect(
      parseJksKeystore(readFixture('jks-private.jks'), 'wrong-password'),
    ).rejects.toThrow(/incorrect jks password or corrupted keystore/i);
  });

  it('rejects malformed input', async () => {
    await expect(
      parseJksKeystore(Buffer.from('not a keystore'), password),
    ).rejects.toThrow(/failed to parse jks keystore/i);
  });

  it('rejects a DER certificate instead of treating it as a JKS keystore', async () => {
    await expect(
      parseJksKeystore(readFixture('jks-der-certificate.cer'), password),
    ).rejects.toThrow(/failed to parse jks keystore|invalid keystore format/i);
  });

  it('rejects unsupported JCEKS secret-key entries', async () => {
    await expect(
      parseJksKeystore(readFixture('jceks-secret.jceks'), password),
    ).rejects.toThrow(/failed to parse jks keystore|invalid keystore format|no supported x\.509 entries/i);
  });

  it('rejects PKCS#12 input so callers can preserve the P12 parser', async () => {
    await expect(
      parseJksKeystore(readFixture('jks-pkcs12.p12'), password),
    ).rejects.toThrow(/invalid keystore format/i);
  });

  it('rejects an empty buffer', async () => {
    await expect(parseJksKeystore(Buffer.alloc(0), password)).rejects.toThrow();
  });
});