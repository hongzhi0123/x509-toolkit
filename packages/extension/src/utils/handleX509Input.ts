import * as vscode from 'vscode';
import { canonicalizePemBlocks, containsPemBlock, parseCertificate, parsePEMChain, parseCsr, parseJksKeystore, parseP12, looksLikeKeyFile } from '@x509-toolkit/core';
import {
  getOrCreatePanel,
  sendLoading,
  sendCertificates,
  sendKeystore,
  sendCsr,
  sendError,
  requestPassphraseFromWebview,
} from '../panels/mainViewerPanel';
import { openKeyFromBuffer } from '../panels/keyPanel';
import { openCrlFromBuffer } from '../panels/crlPanel';

function isPemCrlText(text: string): boolean {
  return text.includes('-----BEGIN X509 CRL-----');
}

function isCsrText(text: string): boolean {
  return (
    text.includes('-----BEGIN CERTIFICATE REQUEST-----') ||
    text.includes('-----BEGIN NEW CERTIFICATE REQUEST-----')
  );
}

function isJksBuffer(raw: Buffer): boolean {
  return raw.length >= 4 &&
    raw[0] === 0xfe && raw[1] === 0xed &&
    raw[2] === 0xfe && raw[3] === 0xed;
}

/**
 * A PFX starts with SEQUENCE { INTEGER version (3), ContentInfo ... }.
 * Checking the ContentInfo content type avoids treating an arbitrary DER
 * certificate (which also starts with SEQUENCE) as a password-protected PFX.
 */
function isP12Buffer(raw: Buffer): boolean {
  try {
    const readTlv = (buffer: Buffer, state: { offset: number }): { tag: number; value: Buffer } => {
      if (state.offset + 2 > buffer.length) throw new Error('truncated');
      const tag = buffer[state.offset++];
      const lengthByte = buffer[state.offset++];
      let length: number;
      if (lengthByte < 0x80) {
        length = lengthByte;
      } else {
        const count = lengthByte & 0x7f;
        if (count === 0 || count > 4 || state.offset + count > buffer.length) throw new Error('invalid length');
        length = 0;
        for (let i = 0; i < count; i++) length = (length * 256) + buffer[state.offset++];
      }
      if (state.offset + length > buffer.length) throw new Error('truncated');
      const value = buffer.subarray(state.offset, state.offset + length);
      state.offset += length;
      return { tag, value };
    };

    const outer = readTlv(raw, { offset: 0 });
    if (outer.tag !== 0x30) return false;
    const outerState = { offset: 0 };
    const version = readTlv(outer.value, outerState);
    if (version.tag !== 0x02 || version.value.length !== 1 || version.value[0] !== 3) return false;
    const contentInfo = readTlv(outer.value, outerState);
    if (contentInfo.tag !== 0x30) return false;
    const contentType = readTlv(contentInfo.value, { offset: 0 });
    if (contentType.tag !== 0x06) return false;
    const dataOid = Buffer.from([0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01]);
    const signedDataOid = Buffer.from([0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02]);
    const encryptedDataOid = Buffer.from([0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x06]);
    return contentType.value.equals(dataOid) ||
      contentType.value.equals(signedDataOid) ||
      contentType.value.equals(encryptedDataOid);
  } catch {
    return false;
  }
}

function getMainViewerPanel(context: vscode.ExtensionContext): vscode.WebviewPanel {
  const panel = getOrCreatePanel(context.extensionUri, context);
  sendLoading(panel);
  return panel;
}

/**
 * Parses PEM text and routes it to the appropriate panel.
 * Handles errors internally.
 */
export async function sendParsedPemText(
  text: string,
  context: vscode.ExtensionContext,
): Promise<void> {
  let panel: vscode.WebviewPanel | undefined;
  try {
    const normalizedText = containsPemBlock(text) ? canonicalizePemBlocks(text) : text;
    const buf = Buffer.from(normalizedText);
    if (looksLikeKeyFile(buf)) {
      await openKeyFromBuffer(context, buf, 'private key');
      return;
    }
    if (isPemCrlText(normalizedText)) {
      await openCrlFromBuffer(context, buf, 'selected-text.pem', 'pem');
      return;
    }

    panel = getMainViewerPanel(context);
    if (isCsrText(normalizedText)) {
      const csrData = await parseCsr(normalizedText);
      sendCsr(panel, csrData);
    } else {
      const chain = await parsePEMChain(normalizedText);
      chain.forEach(c => { c.sourceFormat = 'pem'; });
      sendCertificates(panel, chain, 0);
    }
  } catch (err: unknown) {
    if (panel) {
      sendError(panel, (err as Error).message ?? String(err));
    } else {
      vscode.window.showErrorMessage((err as Error).message ?? String(err));
    }
  }
}

/**
 * Handles a raw certificate file buffer — dispatches to JKS, P12, CSR, PEM chain, or DER
 * based on the file extension and content headers, then sends the result to the panel.
 * For JKS and P12/PFX files, prompts for a passphrase via the webview. Handles errors internally.
 */
export async function sendParsedFile(
  raw: Buffer,
  ext: string,
  fileName: string,
  context: vscode.ExtensionContext,
): Promise<void> {
  let panel: vscode.WebviewPanel | undefined;
  try {
    const lowerExt = ext.toLowerCase();
    const asText = raw.toString('utf8').replace(/\r\n/g, '\n').replace(/\r/g, '\n').trim();
    const normalizedText = containsPemBlock(asText) ? canonicalizePemBlocks(asText) : asText;
    const normalizedRaw = normalizedText === asText ? raw : Buffer.from(normalizedText, 'utf8');

    // Prefer explicit PEM markers over file extension when they disagree.
    if (isPemCrlText(normalizedText)) {
      await openCrlFromBuffer(context, normalizedRaw, fileName, 'pem');
      return;
    }

    if (isCsrText(normalizedText)) {
      panel = getMainViewerPanel(context);
      const csrData = await parseCsr(normalizedRaw);
      sendCsr(panel, csrData);
      return;
    }

    if (normalizedText.includes('-----BEGIN CERTIFICATE-----')) {
      panel = getMainViewerPanel(context);
      const chain = await parsePEMChain(normalizedText);
      chain.forEach(c => { c.sourceFormat = 'pem'; });
      sendCertificates(panel, chain, 0);
      return;
    }

    if (looksLikeKeyFile(normalizedRaw) || lowerExt === 'key' || lowerExt === 'pk8' || lowerExt === 'p8') {
      await openKeyFromBuffer(context, normalizedRaw, fileName);
      return;
    }

    if (lowerExt === 'crl') {
      await openCrlFromBuffer(context, raw, fileName, lowerExt);
      return;
    }

    panel = getMainViewerPanel(context);
    const isJks = lowerExt === 'jks' || isJksBuffer(raw);
    const isP12 = lowerExt === 'p12' || lowerExt === 'pfx' || isP12Buffer(raw);
    if (isJks) {
      const password = await requestPassphraseFromWebview(panel, fileName, {
        title: 'JKS Keystore Password',
        description: `Enter the password for ${fileName}. Leave empty if the keystore has no password.`,
        buttonLabel: 'Open',
      });
      if (password === null) {
        sendError(panel, 'Operation cancelled.');
        return;
      }
      try {
        const entries = await parseJksKeystore(raw, password);
        sendKeystore(panel, entries, 0, 0);
      } catch (jksError: unknown) {
        const jksMessage = (jksError as Error).message ?? String(jksError);
        if (!/failed to parse jks keystore:\s*invalid keystore format/i.test(jksMessage)) {
          throw jksError;
        }

        const certificates = await parseP12(raw, password);
        certificates.forEach(c => { c.sourceFormat = 'p12'; });
        sendCertificates(panel, certificates, 0);
      }
      return;
    }

    if (isP12) {
      const password = await requestPassphraseFromWebview(panel, fileName, {
        title: 'P12 / PFX Password',
        description: `Enter the password for ${fileName}. Leave empty if the file has no password.`,
        buttonLabel: 'Open',
      });
      if (password === null) {
        sendError(panel, 'Operation cancelled.');
        return;
      }
      const certs = await parseP12(raw, password);
      certs.forEach(c => { c.sourceFormat = 'p12'; });
      sendCertificates(panel, certs, 0);
      return;
    }

    if (lowerExt === 'csr' || lowerExt === 'req') {
      const csrData = await parseCsr(raw);
      sendCsr(panel, csrData);
      return;
    }

    const cert = await parseCertificate(raw);
    cert.sourceFormat = 'der';
    sendCertificates(panel, [cert], 0);
  } catch (err: unknown) {
    if (panel) {
      sendError(panel, (err as Error).message ?? String(err));
    } else {
      vscode.window.showErrorMessage((err as Error).message ?? String(err));
    }
  }
}
