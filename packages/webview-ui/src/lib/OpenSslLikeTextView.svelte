<script lang="ts">
  import { createEventDispatcher } from 'svelte';
  import type { CertificateData, CsrData, StandaloneKeyData } from '../types';
  import { formatDNForDisplay } from './dnDisplay';
  import { formatHexValue, formatRsaModulus } from './valueFormat';

  /** Exactly one of these should be provided. */
  export let cert: CertificateData | undefined = undefined;
  export let csr: CsrData | undefined = undefined;
  export let keyData: StandaloneKeyData | undefined = undefined;

  const dispatch = createEventDispatcher<{ copy: string; back: void }>();

  const INPUT_FORMAT_LABELS: Record<string, string> = {
    'pkcs8-pem': 'PKCS#8 PEM',
    'encrypted-pkcs8-pem': 'PKCS#8 PEM (encrypted)',
    'pkcs1-pem': 'PKCS#1 PEM',
    'sec1-pem': 'SEC1 PEM',
    'spki-pem': 'SPKI PEM',
    'pkcs1-pub-pem': 'PKCS#1 Public PEM',
    'spki-der': 'SPKI DER',
    'der': 'DER (binary)',
    'unknown': 'Unknown',
  };

  function formatDate(iso: string): string {
    return new Date(iso).toLocaleString(undefined, {
      year: 'numeric', month: 'short', day: '2-digit',
      hour: '2-digit', minute: '2-digit', second: '2-digit',
      timeZoneName: 'short',
    });
  }

  function formatHexBlocks(hexValue: string, bytesPerLine = 18): string[] {
    const bytes = hexValue.split(':').filter(Boolean);
    const lines: string[] = [];
    for (let i = 0; i < bytes.length; i += bytesPerLine) {
      lines.push(`         ${bytes.slice(i, i + bytesPerLine).join(':')}`);
    }
    return lines;
  }

  function formatIndentedHex(hexValue: string, indent: string, bytesPerLine = 15): string[] {
    const bytes = hexValue.split(':').filter(Boolean);
    const lines: string[] = [];
    for (let i = 0; i < bytes.length; i += bytesPerLine) {
      lines.push(`${indent}${bytes.slice(i, i + bytesPerLine).join(':')}`);
    }
    return lines;
  }

  function extensionLines(name: string, critical: boolean, value: string): string[] {
    const lines: string[] = [];
    const normalized = value.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
    const parts = normalized.split('\n').map(part => part.trimEnd()).filter(Boolean);

    if (parts.length === 0) {
      lines.push(`            ${name}${critical ? ': critical' : ':'}`);
      return lines;
    }

    lines.push(`            ${name}${critical ? ': critical' : ':'}`);
    for (const part of parts) {
      lines.push(`                ${part}`);
    }
    return lines;
  }

  /** Convert a PEM block into colon-separated lowercase hex bytes (best effort). */
  function pemToColonHex(pem: string): string {
    try {
      const b64 = pem
        .replace(/-----BEGIN [^-]+-----/g, '')
        .replace(/-----END [^-]+-----/g, '')
        .replace(/\s+/g, '');
      const binary = atob(b64);
      const bytes: string[] = [];
      for (let i = 0; i < binary.length; i++) {
        bytes.push(binary.charCodeAt(i).toString(16).padStart(2, '0'));
      }
      return bytes.join(':');
    } catch {
      return '';
    }
  }

  function formatKeyIdentifierValue(name: string, value: string): string {
    if (name === 'Subject Key Identifier') {
      return formatHexValue(value, 'hex') ?? value;
    }
    if (name !== 'Authority Key Identifier') return value;
    return value.split('\n').map((line) => {
      if (!line.startsWith('Key ID:')) return line;
      const keyId = line.slice('Key ID:'.length).trim();
      return `Key ID: ${formatHexValue(keyId, 'hex') ?? keyId}`;
    }).join('\n');
  }

  /** Render a colon-separated hex integer as decimal, for openssl-style "65537 (0x10001)". */
  function colonHexToDecimal(hexValue: string): string | null {
    const compact = hexValue.replace(/:/g, '').replace(/^0+/, '');
    if (!compact || !/^[0-9a-f]+$/i.test(compact)) return null;
    try {
      return BigInt(`0x${compact}`).toString(10);
    } catch {
      return null;
    }
  }

  function exponentLine(label: string, hexValue: string | undefined): string {
    if (!hexValue) return '';
    const compact = hexValue.replace(/:/g, '').replace(/^0+/, '');
    if (!compact || !/^[0-9a-f]+$/i.test(compact)) return '';
    const decimal = colonHexToDecimal(hexValue);
    if (!decimal) return '';
    return `${label}${decimal} (0x${compact.toLowerCase()})`;
  }

  function buildCertificateText(data: CertificateData): string {
    const lines: string[] = [];

    lines.push('Certificate:');
    lines.push('    Data:');
    lines.push(`        Version: ${data.version} (0x${Math.max(0, data.version - 1).toString(16)})`);
    lines.push('        Serial Number:');
    lines.push(`            ${data.serialNumber}`);
    lines.push(`        Signature Algorithm: ${data.signature.algorithm}`);
    lines.push(`        Issuer: ${formatDNForDisplay(data.issuer.raw)}`);
    lines.push('        Validity');
    lines.push(`            Not Before: ${formatDate(data.validity.notBefore)}`);
    lines.push(`            Not After : ${formatDate(data.validity.notAfter)}`);
    lines.push(`        Subject: ${formatDNForDisplay(data.subject.raw)}`);
    lines.push('        Subject Public Key Info:');
    lines.push(`            Public Key Algorithm: ${data.publicKey.algorithm}`);
    if (data.publicKey.keySize) {
      lines.push(`                Public-Key: (${data.publicKey.keySize} bit)`);
      if (data.publicKey.modulus) {
        lines.push('                Modulus:');
        lines.push(...formatIndentedHex(formatRsaModulus(data.publicKey.modulus), '                    '));
      } else {
        lines.push('                pub:');
        lines.push(...formatIndentedHex(data.publicKey.spki, '                    '));
      }
      const exponent = exponentLine('                Exponent: ', data.publicKey.publicExponent);
      if (exponent) lines.push(exponent);
    }
    if (data.publicKey.namedCurve) {
      lines.push(`                ASN1 OID: ${data.publicKey.namedCurve}`);
    }

    if (data.extensions.length > 0) {
      lines.push('        X509v3 extensions:');
      for (const ext of data.extensions) {
        lines.push(...extensionLines(ext.name, ext.critical, formatKeyIdentifierValue(ext.name, ext.value)));
      }
    }

    lines.push(`    Signature Algorithm: ${data.signature.algorithm}`);
    lines.push('    Signature Value:');
    lines.push(...formatHexBlocks(data.signature.value));
    lines.push('');
    lines.push('Toolkit Info:');
    lines.push(`    Certificate Authority: ${data.isCA ? 'TRUE' : 'FALSE'}`);
    lines.push(`    Self-Signed: ${data.isSelfSigned ? 'TRUE' : 'FALSE'}`);
    lines.push(`    Validity Status: ${data.validity.isExpired ? 'EXPIRED' : `VALID (${data.validity.daysRemaining} days remaining)`}`);
    lines.push('');
    lines.push('Fingerprint:');
    lines.push(`    SHA1: ${data.fingerprints.sha1}`);
    lines.push(`    SHA256: ${data.fingerprints.sha256}`);

    return lines.join('\n');
  }

  function buildCertificateRequestText(data: CsrData): string {
    const lines: string[] = [];

    lines.push('Certificate Request:');
    lines.push('    Data:');
    lines.push('        Version: 1 (0x0)');
    lines.push(`        Subject: ${formatDNForDisplay(data.subject.raw)}`);
    lines.push('        Subject Public Key Info:');
    lines.push(`            Public Key Algorithm: ${data.publicKey.algorithm}`);
    if (data.publicKey.keySize) {
      lines.push(`                Public-Key: (${data.publicKey.keySize} bit)`);
    }
    lines.push('                pub:');
    lines.push(...formatIndentedHex(data.publicKey.spki, '                    '));
    if (data.publicKey.namedCurve) {
      lines.push(`                ASN1 OID: ${data.publicKey.namedCurve}`);
    }

    if (data.extensions.length > 0) {
      lines.push('        Requested Extensions:');
      for (const ext of data.extensions) {
        lines.push(...extensionLines(ext.name, ext.critical, formatKeyIdentifierValue(ext.name, ext.value)));
      }
    }

    lines.push(`    Signature Algorithm: ${data.signatureAlgorithm}`);
    lines.push('');
    lines.push('Toolkit Info:');
    lines.push(`    Requested Extensions: ${data.extensions.length}`);
    if (data.privateKeyDescription) {
      lines.push(`    Associated Private Key: ${data.privateKeyDescription}`);
    }

    return lines.join('\n');
  }

  function buildKeyText(data: StandaloneKeyData): string {
    const lines: string[] = [];
    const isPrivate = data.kind === 'private';
    const header = isPrivate ? 'Private-Key' : 'Public-Key';
    const sizeSuffix = data.keySize
      ? ` (${data.keySize} bit)`
      : data.namedCurve
        ? ` (${data.namedCurve})`
        : ` (${data.algorithm})`;

    lines.push(`${header}:${sizeSuffix}`);

    if (data.modulus) {
      lines.push(isPrivate ? 'modulus:' : 'Modulus:');
      lines.push(...formatIndentedHex(data.modulus, '    '));
    }

    const exponent = exponentLine(isPrivate ? 'publicExponent: ' : 'Exponent: ', data.publicExponent);
    if (exponent) {
      lines.push(exponent);
    }

    // RSA is fully described by modulus + exponent, so only show the encoded
    // public key for the algorithms where openssl prints a `pub:` block.
    if (!data.modulus) {
      const spkiHex = pemToColonHex(data.spkiPem);
      if (spkiHex) {
        lines.push('pub:');
        lines.push(...formatIndentedHex(spkiHex, '    '));
      }
      if (data.namedCurve) {
        lines.push(`ASN1 OID: ${data.namedCurve}`);
      }
    }

    lines.push('');
    lines.push('Toolkit Info:');
    lines.push(`    Kind: ${isPrivate ? 'Private Key' : 'Public Key'}`);
    lines.push(`    Algorithm: ${data.algorithm}`);
    if (data.keySize) {
      lines.push(`    Key Size: ${data.keySize} bits`);
    }
    if (data.namedCurve) {
      lines.push(`    Curve: ${data.namedCurve}`);
    }
    lines.push(`    Key Identifier (SHA-1 of SPKI): ${data.keyId}`);
    if (isPrivate) {
      lines.push(`    Encrypted on Disk: ${data.isEncrypted ? 'Yes' : 'No'}`);
    }
    lines.push(`    Source Format: ${INPUT_FORMAT_LABELS[data.inputFormat] ?? data.inputFormat}`);

    return lines.join('\n');
  }

  function buildArtifact(
    certData: CertificateData | undefined,
    csrData: CsrData | undefined,
    key: StandaloneKeyData | undefined,
  ): { text: string; pemLabel: string; pem: string } {
    if (certData) {
      return { text: buildCertificateText(certData), pemLabel: 'Certificate PEM', pem: certData.raw };
    }
    if (csrData) {
      return {
        text: buildCertificateRequestText(csrData),
        pemLabel: 'Certificate Request (PKCS#10) PEM',
        pem: csrData.raw,
      };
    }
    if (key) {
      return {
        text: buildKeyText(key),
        pemLabel: key.kind === 'private' ? 'Private Key PEM (PKCS#8)' : 'Public Key PEM (SPKI)',
        pem: key.kind === 'private' ? (key.pkcs8Pem ?? '') : key.spkiPem,
      };
    }
    return { text: '', pemLabel: '', pem: '' };
  }

  $: artifact = buildArtifact(cert, csr, keyData);
</script>

<div class="openssl-like" data-testid="openssl-like-view">
  <div class="openssl-toolbar">
    <!-- <button class="copy-btn" on:click={() => dispatch('back')} title="Back to standard details">
      Back to Standard View
    </button> -->
    <button class="copy-btn" on:click={() => dispatch('copy', artifact.text)} title="Copy OpenSSL-like text">
      Copy Text
    </button>
  </div>

  <pre class="openssl-text">{artifact.text}</pre>

  {#if artifact.pem}
    <div class="openssl-raw-wrap">
      <div class="openssl-raw-title">{artifact.pemLabel}</div>
      <pre class="openssl-text">{artifact.pem}</pre>
    </div>
  {/if}
</div>

<style>
  .openssl-like {
    display: flex;
    flex-direction: column;
    gap: 0.55rem;
  }

  .openssl-toolbar {
    display: flex;
    justify-content: flex-end;
    gap: 0.4rem;
    flex-wrap: wrap;
    padding: 0.15rem 0.1rem 0;
  }

  .openssl-text {
    margin: 0;
    padding: 0.8rem;
    font-family: var(--vscode-editor-font-family, 'Courier New', monospace);
    font-size: 0.74rem;
    line-height: 1.55;
    white-space: pre-wrap;
    word-break: break-word;
    color: var(--vscode-editor-foreground);
    background: var(--vscode-input-background, rgba(0,0,0,0.18));
    border-radius: 4px;
    border: 1px solid var(--vscode-input-border, rgba(255,255,255,0.09));
  }

  .openssl-raw-wrap {
    display: flex;
    flex-direction: column;
    gap: 0.25rem;
  }

  .openssl-raw-title {
    font-size: 0.7rem;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: var(--vscode-descriptionForeground, #888);
    font-weight: 600;
    padding: 0 0.1rem;
  }
</style>
