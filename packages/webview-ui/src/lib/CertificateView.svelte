<script lang="ts">
  import { createEventDispatcher } from 'svelte';
  import type { CertificateData, DistinguishedName, PrivateKeyInfo } from '../types';
  import X509ViewShell from './X509ViewShell.svelte';
  import SectionCard from './SectionCard.svelte';
  import FieldRow from './FieldRow.svelte';
  import DistinguishedNameSection from './DistinguishedNameSection.svelte';
  import PublicKeySection from './PublicKeySection.svelte';
  import RawPemDisplay from './RawPemDisplay.svelte';
  import SummaryBar from './SummaryBar.svelte';
  import KeyDivider from './KeyDivider.svelte';
  import ValidityIndicator from './ValidityIndicator.svelte';
  import OpenSslLikeTextView from './OpenSslLikeTextView.svelte';
  import ExtensionsList from './ExtensionsList.svelte';
  import SignatureSection from './SignatureSection.svelte';
  import Fingerprints from './Fingerprints.svelte';
  import { formatHexValue, getAvailableFormats, modeBadgeText, nextValueMode } from './valueFormat';
  import type { ValueMode } from './valueFormat';

  export let cert: CertificateData;
  export let loadingUrls: Set<string> = new Set();
  export let topOffset = 0;
  /** PEM strings for all certs in the current display chain (EE first, then CAs). */
  export let chainPems: string[] = [];
  export let certIndex: number = 0;
  export let importedPrivateKey: PrivateKeyInfo | undefined = undefined;
  export let importKeyError: string | undefined = undefined;
  export let keystoreAlias: string | undefined = undefined;
  export let showTextEditorButton = false;

  const dispatch = createEventDispatcher<{ copy: string; loadCaIssuer: string; export: { pem: string; suggestedName: string; format: 'pem' | 'der' }; convertOutput: { pem: string; suggestedName: string; output: 'pem-wrapped' | 'pem-single-line' | 'base64'; destination: 'copy' | 'save' }; exportPrivateKey: { keyPem: string; suggestedName: string }; createP12: { certPems: string[]; suggestedName: string; keyPem?: string }; importPrivateKey: { certIndex: number; spkiPem: string }; openConvertHub: void; openAsTextEditor: void }>();

  function copy(value: string): void {
    dispatch('copy', value);
  }

  function exportCertAs(format: 'pem' | 'der'): void {
    const cn = cert.subject.commonName ?? cert.issuer.commonName ?? 'certificate';
    const safeName = cn.replace(/[^a-zA-Z0-9_.-]/g, '_').slice(0, 64);
    dispatch('export', { pem: cert.raw, suggestedName: `${safeName}.${format}`, format });
  }

  function convertOutput(output: 'pem-wrapped' | 'pem-single-line' | 'base64', destination: 'copy' | 'save'): void {
    const cn = cert.subject.commonName ?? cert.issuer.commonName ?? 'certificate';
    const safeName = cn.replace(/[^a-zA-Z0-9_.-]/g, '_').slice(0, 64);
    dispatch('convertOutput', { pem: cert.raw, suggestedName: safeName, output, destination });
  }

  function openAsTextEditor(): void {
    dispatch('openAsTextEditor');
  }

  function createP12(): void {
    const cn = cert.subject.commonName ?? cert.issuer.commonName ?? 'certificate';
    const safeName = cn.replace(/[^a-zA-Z0-9_.-]/g, '_').slice(0, 64);
    // EE cert first, then the rest of the chain as CA certs
    const allPems = chainPems.length > 0 ? chainPems : [cert.raw];
    // Use the private key already present in the cert (from P12 import or manual import)
    const keyPem = cert.privateKey?.pem ?? importedPrivateKey?.pem;
    dispatch('createP12', { certPems: allPems, suggestedName: `${safeName}.p12`, keyPem });
  }

  function exportPrivKey(): void {
    const cn = cert.subject.commonName ?? cert.issuer.commonName ?? 'certificate';
    const safeName = cn.replace(/[^a-zA-Z0-9_.-]/g, '_').slice(0, 64);
    const keyPem = (cert.privateKey ?? importedPrivateKey)!.pem;
    dispatch('exportPrivateKey', { keyPem, suggestedName: `${safeName}.key` });
  }

  function formatDate(iso: string): string {
    return new Date(iso).toLocaleString(undefined, {
      year: 'numeric', month: 'short', day: '2-digit',
      hour: '2-digit', minute: '2-digit', second: '2-digit',
      timeZoneName: 'short',
    });
  }

  function camelToLabel(key: string): string {
    return key
      .replace(/([A-Z])/g, ' $1')
      .replace(/^./, c => c.toUpperCase());
  }

  function dnFields(dn: DistinguishedName): { label: string; value: string }[] {
    return (Object.entries(dn) as [string, string][])
      .filter(([key, value]) => key !== 'raw' && value)
      .map(([key, value]) => ({ label: camelToLabel(key), value }));
  }

  function validityStatus(v: { isExpired: boolean; daysRemaining: number }): string {
    if (v.isExpired) return `Expired ${Math.abs(v.daysRemaining)} day(s) ago`;
    if (v.daysRemaining <= 30) return `Expires in ${v.daysRemaining} day(s)`;
    return `Valid — ${v.daysRemaining} days remaining`;
  }

  $: subjectRows = dnFields(cert.subject);
  $: issuerRows  = dnFields(cert.issuer);

  // Derive DER bytes from PEM for the hex dump
  $: derHex = (() => {
    try {
      const b64 = cert.raw
        .replace(/-----BEGIN CERTIFICATE-----/g, '')
        .replace(/-----END CERTIFICATE-----/g, '')
        .replace(/\s+/g, '');
      const binary = atob(b64);
      const bytes = new Uint8Array(binary.length);
      for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
      return bytes;
    } catch { return new Uint8Array(0); }
  })();

  $: hexDump = (() => {
    const lines: string[] = [];
    const COLS = 16;
    for (let off = 0; off < derHex.length; off += COLS) {
      const slice = derHex.slice(off, off + COLS);
      const hex   = Array.from(slice).map(b => b.toString(16).padStart(2, '0')).join(' ');
      const ascii = Array.from(slice).map(b => (b >= 0x20 && b < 0x7f) ? String.fromCharCode(b) : '.').join('');
      const pad   = '   '.repeat(COLS - slice.length);
      lines.push(`${off.toString(16).padStart(8, '0')}  ${hex}${pad}  |${ascii}|`);
    }
    return lines.join('\n');
  })();

  $: hexDumpText = hexDump;

  let privKeyPemOpen = false;
  let actionsOpen = false;
  let serialMode: ValueMode = 'hex';

  function toggleActions() { actionsOpen = !actionsOpen; }
  function closeActions() { actionsOpen = false; }

  /** Svelte action: fires callback when a click occurs outside the node. */
  function clickOutside(node: HTMLElement, handler: () => void) {
    function onDocClick(e: MouseEvent) {
      if (!node.contains(e.target as Node)) handler();
    }
    document.addEventListener('mousedown', onDocClick, true);
    return { destroy() { document.removeEventListener('mousedown', onDocClick, true); } };
  }

  $: effectivePrivateKey = cert.privateKey ?? importedPrivateKey;
  $: serialAvailableModes = getAvailableFormats(cert.serialNumber);
  $: serialMode = serialAvailableModes.includes(serialMode) ? serialMode : (serialAvailableModes[0] ?? 'hex');
  $: serialDisplayValue = formatHexValue(cert.serialNumber, serialMode) ?? cert.serialNumber;
  $: summaryMetrics = [
    { label: 'Signature', value: cert.signature.algorithm },
    ...(cert.publicKey.keySize ? [{ label: 'Key Size', value: `${cert.publicKey.keySize} bits` }] : []),
    ...(cert.publicKey.namedCurve ? [{ label: 'Curve', value: cert.publicKey.namedCurve }] : []),
    ...(cert.subject.organization ? [{ label: 'Organization', value: cert.subject.organization }] : []),
    ...(cert.subject.country ? [{ label: 'Country', value: cert.subject.country }] : []),
    {
      label: 'Extensions',
      value: `${cert.extensions.length}${cert.extensions.filter(e => e.critical).length > 0 ? ` (${cert.extensions.filter(e => e.critical).length} critical)` : ''}`,
    },
  ];
</script>

<div class="cert-view">
  <X509ViewShell
    {topOffset}
    resetKey={cert}
    {showTextEditorButton}
    standardViewTitle="Back to standard certificate details"
    on:openAsTextEditor={openAsTextEditor}
  >
    <div slot="header-left" class="cert-header-left">
      <div class="cert-icon">🔏</div>
      <div class="cert-title">
        <h1 class="cert-cn">{cert.subject.commonName ?? cert.subject.raw}</h1>
          {#if keystoreAlias}
            <div class="keystore-context" title={`Keystore alias: ${keystoreAlias}`}>
              <span class="keystore-context-label">Keystore alias</span>
              <span class="keystore-context-alias">{keystoreAlias}</span>
            </div>
          {/if}
        <div class="cert-badges">
          <span class="meta-badge version">v{cert.version}</span>
          {#if cert.sourceFormat}
            <span class="meta-badge format" title={`Source format: ${cert.sourceFormat.toUpperCase()}`}>
              {cert.sourceFormat.toUpperCase()}
            </span>
          {/if}
          {#if cert.isCA}
            <span class="meta-badge ca">Certificate Authority</span>
          {:else}
            <span class="meta-badge ee">End-Entity</span>
          {/if}
          {#if cert.isSelfSigned}
            <span class="meta-badge self">Self-Signed</span>
          {/if}
          <span class="meta-validity">
            <ValidityIndicator validity={cert.validity} />
          </span>
        </div>
      </div>
    </div>
    <div slot="header-actions">
      <div class="actions-menu" use:clickOutside={closeActions}>
        <button class="actions-trigger" on:click={toggleActions} aria-haspopup="true" aria-expanded={actionsOpen}>
          Actions <span class="actions-chevron" class:open={actionsOpen}>▾</span>
        </button>
        {#if actionsOpen}
          <div class="actions-dropdown" role="menu">
            <button
              class="actions-item"
              role="menuitem"
              disabled={cert.sourceFormat === 'pem'}
              title={cert.sourceFormat === 'pem' ? 'Already a PEM file' : 'Save certificate as PEM'}
              on:click={() => { exportCertAs('pem'); closeActions(); }}
            >
              <span class="actions-item-icon">⤓</span> Export as PEM
            </button>
            <button
              class="actions-item"
              role="menuitem"
              disabled={cert.sourceFormat === 'der'}
              title={cert.sourceFormat === 'der' ? 'Already a DER file' : 'Save certificate as DER'}
              on:click={() => { exportCertAs('der'); closeActions(); }}
            >
              <span class="actions-item-icon">⤓</span> Export as DER
            </button>
            <hr class="actions-separator" />
            <button class="actions-item" role="menuitem" on:click={() => { convertOutput('pem-wrapped', 'copy'); closeActions(); }}>
              <span class="actions-item-icon">⧉</span> Copy PEM (64-char wrapped)
            </button>
            <button class="actions-item" role="menuitem" on:click={() => { convertOutput('pem-single-line', 'copy'); closeActions(); }}>
              <span class="actions-item-icon">⧉</span> Copy PEM (single line)
            </button>
            <button class="actions-item" role="menuitem" on:click={() => { convertOutput('base64', 'copy'); closeActions(); }}>
              <span class="actions-item-icon">⧉</span> Copy Base64 only
            </button>
            <button class="actions-item" role="menuitem" on:click={() => { convertOutput('pem-single-line', 'save'); closeActions(); }}>
              <span class="actions-item-icon">⤓</span> Save PEM (single line)
            </button>
            <button class="actions-item" role="menuitem" on:click={() => { convertOutput('base64', 'save'); closeActions(); }}>
              <span class="actions-item-icon">⤓</span> Save Base64 only
            </button>
            {#if !cert.isCA}
              <button
                class="actions-item"
                role="menuitem"
                disabled={cert.sourceFormat === 'p12' && chainPems.length <= 1}
                title={cert.sourceFormat === 'p12' && chainPems.length <= 1
                  ? 'Already a P12 file'
                  : cert.sourceFormat === 'p12'
                    ? 'Re-create P12 with the loaded CA chain'
                    : 'Package certificate and chain into a P12 / PFX'}
                on:click={() => { createP12(); closeActions(); }}
              >
                <span class="actions-item-icon">🔒</span> Create P12 / PFX
              </button>
            {/if}
            {#if effectivePrivateKey}
              <button
                class="actions-item"
                role="menuitem"
                title="Save private key as PKCS#8 PEM"
                on:click={() => { exportPrivKey(); closeActions(); }}
              >
                <span class="actions-item-icon">🗝️</span> Export Private Key
              </button>
            {/if}
            <hr class="actions-separator" />
            <button
              class="actions-item"
              role="menuitem"
              title="Open Format Conversion Hub"
              on:click={() => { dispatch('openConvertHub'); closeActions(); }}
            >
              <span class="actions-item-icon">🔄</span> Open Conversion Hub…
            </button>
          </div>
        {/if}
      </div>
    </div>

  <!-- ── Quick-look summary bar ── -->
  <div slot="summary">
    <SummaryBar metrics={summaryMetrics} />
  </div>

  <!-- ── Sections ── -->
  <div slot="standard">

    <!-- Subject -->
    <DistinguishedNameSection
      title="Subject"
      icon="👤"
      fields={subjectRows}
      rawDn={cert.subject.raw}
      on:copy={(e) => copy(e.detail)}
    />

    <!-- Issuer -->
    <DistinguishedNameSection
      title="Issuer"
      icon="🏛️"
      fields={issuerRows}
      rawDn={cert.issuer.raw}
      on:copy={(e) => copy(e.detail)}
    />

    <!-- Validity -->
    <SectionCard title="Validity" icon="📅">
      <FieldRow label="Not Before"    value={formatDate(cert.validity.notBefore)} copyable on:copy={() => copy(cert.validity.notBefore)} />
      <FieldRow label="Not After"     value={formatDate(cert.validity.notAfter)}  copyable on:copy={() => copy(cert.validity.notAfter)} />
      <FieldRow label="Status"        value={validityStatus(cert.validity)} />
      <div class="field-row serial-row">
        <span class="fl">Serial Number</span>
        <span class="fv mono">{serialDisplayValue}</span>
        <div class="serial-actions">
          {#if serialAvailableModes.length > 1}
            <button
              class="copy-btn serial-toggle-btn"
              on:click={() => serialMode = nextValueMode(serialMode, serialAvailableModes)}
              title="Toggle serial format (hex/decimal/base64)"
              aria-label="Toggle serial number format"
            >{modeBadgeText(serialMode)}</button>
          {/if}
          <button class="copy-btn" on:click={() => copy(serialDisplayValue)} title="Copy">⧉</button>
        </div>
      </div>
    </SectionCard>

    <!-- Public Key -->
    <SectionCard title="Public Key" icon="🔑">
      <PublicKeySection
        publicKey={{
          algorithm: cert.publicKey.algorithm,
          keySize: cert.publicKey.keySize,
          namedCurve: cert.publicKey.namedCurve,
          modulus: cert.publicKey.modulus,
          spki: cert.publicKey.spki,
          spkiPem: cert.publicKey.spkiPem,
        }}
        on:copy={(e) => copy(e.detail)}
      >
        <svelte:fragment slot="spki-actions">
          {#if !effectivePrivateKey}
            <button class="copy-btn import-key-btn" on:click|stopPropagation={() => dispatch('importPrivateKey', { certIndex, spkiPem: cert.publicKey.spkiPem })} title="Import matching private key">🔑 Import Key</button>
          {/if}
        </svelte:fragment>
      </PublicKeySection>
    </SectionCard>

    <!-- Extensions -->
    {#if cert.extensions.length > 0}
      <SectionCard title="Extensions ({cert.extensions.length})" icon="🧩">
        <ExtensionsList
          extensions={cert.extensions}
          {loadingUrls}
          on:copy={(e) => copy(e.detail)}
          on:loadCaIssuer={(e) => dispatch('loadCaIssuer', e.detail)}
        />
      </SectionCard>
    {/if}

    <!-- Signature -->
    <SectionCard title="Signature" icon="✍️">
      <SignatureSection signature={cert.signature} on:copy={(e) => copy(e.detail)} />
    </SectionCard>

    <!-- Fingerprints -->
    <SectionCard title="Fingerprints" icon="🔎">
      <Fingerprints fingerprints={cert.fingerprints} on:copy={(e) => copy(e.detail)} />
    </SectionCard>

    <!-- Raw PEM -->
    <SectionCard title="Raw Certificate (PEM)" icon="📄" collapsed={true}>
      <RawPemDisplay pem={cert.raw}>
        <button slot="actions" class="copy-btn raw-copy-btn" on:click={() => copy(cert.raw)} title="Copy PEM">
          ⧉
        </button>
      </RawPemDisplay>
    </SectionCard>

    <!-- Binary DER hex dump -->
    <SectionCard title="Binary Data (DER, {derHex.length} bytes)" icon="🗂️" collapsed={true}>
      <div class="raw-pem-wrap">
        <button class="copy-btn raw-copy-btn" on:click={() => copy(hexDumpText)} title="Copy hex dump">
          ⧉
        </button>
        <pre class="hex-dump">{hexDump}</pre>
      </div>
    </SectionCard>

    <!-- Private Key (separate artifact — shown after certificate sections) -->
    {#if effectivePrivateKey}
      <KeyDivider />
      <SectionCard title="Private Key" icon="🗝️" variant="key">
        {#if importKeyError}
          <div class="key-import-error">⚠️ {importKeyError}</div>
        {/if}
        <FieldRow label="Algorithm" value={effectivePrivateKey.algorithm} />
        {#if effectivePrivateKey.keySize}
          <FieldRow label="Key Size" value="{effectivePrivateKey.keySize} bits" />
        {/if}
        {#if effectivePrivateKey.namedCurve}
          <FieldRow label="Named Curve" value={effectivePrivateKey.namedCurve} />
        {/if}
        <div class="key-pem-block">
          <button class="key-pem-toolbar" on:click={() => privKeyPemOpen = !privKeyPemOpen} aria-expanded={privKeyPemOpen}>
            <span class="key-pem-left">
              <span class="pem-chevron" style="transform: rotate({privKeyPemOpen ? '270deg' : '90deg'})">›</span>
              <span class="fh-label">PKCS#8 (Private Key)</span>
            </span>
            <div class="key-btn-row">
              <button class="copy-btn" on:click|stopPropagation={() => copy(effectivePrivateKey?.hex ?? '')} title="Copy PKCS#8 as hex">⧉ Copy Hex</button>
              <button class="copy-btn" on:click|stopPropagation={() => copy(effectivePrivateKey?.pem ?? '')} title="Copy PKCS#8 as PEM">⧉ Copy PEM</button>
            </div>
          </button>
          {#if privKeyPemOpen}
            <pre class="raw-pem private-key-pem">{effectivePrivateKey.pem}</pre>
          {/if}
        </div>
      </SectionCard>
    {:else if importKeyError}
      <KeyDivider />
      <SectionCard title="Private Key" icon="🗝️" variant="key">
        <div class="key-import-error">⚠️ {importKeyError}</div>
      </SectionCard>
    {/if}
  </div>
  <div slot="alternate" let:backToStandardMode>
      <OpenSslLikeTextView
        {cert}
        on:copy={(e) => copy(e.detail)}
        on:back={backToStandardMode}
      />
  </div>
  </X509ViewShell>
</div>

<style>
  .cert-view {
    display: flex;
    flex-direction: column;
  }

  /* ── Actions dropdown ── */
  .actions-menu {
    position: relative;
  }

  .actions-trigger {
    display: inline-flex;
    align-items: center;
    gap: 0.3rem;
    padding: 0.28rem 0.7rem;
    background: color-mix(in srgb, var(--vscode-focusBorder, #3794ff) 18%, var(--vscode-editor-background, #1e1e1e));
    color: var(--vscode-button-secondaryForeground, var(--vscode-editor-foreground));
    border: 1px solid var(--vscode-panel-border, rgba(255,255,255,0.15));
    border-radius: 4px;
    cursor: pointer;
    font-size: 0.75rem;
    font-family: var(--vscode-font-family);
    white-space: nowrap;
    transition: background 0.12s, border-color 0.12s;
  }
  .actions-trigger:hover {
    background: color-mix(in srgb, var(--vscode-focusBorder, #3794ff) 30%, var(--vscode-editor-background, #1e1e1e));
    border-color: var(--vscode-focusBorder, rgba(255,255,255,0.3));
  }

  .actions-chevron { font-size: 0.65rem; transition: transform 0.15s; }
  .actions-chevron.open { transform: rotate(180deg); }

  .actions-dropdown {
    position: absolute;
    top: calc(100% + 4px);
    right: 0;
    z-index: 100;
    min-width: 180px;
    background: var(--vscode-menu-background, var(--vscode-editorWidget-background, #252526));
    border: 1px solid var(--vscode-menu-border, var(--vscode-panel-border, rgba(255,255,255,0.15)));
    border-radius: 4px;
    box-shadow: 0 4px 12px rgba(0,0,0,0.35);
    padding: 4px 0;
    display: flex;
    flex-direction: column;
  }

  .actions-item {
    display: flex;
    align-items: center;
    gap: 0.5rem;
    padding: 0.4rem 0.8rem;
    background: transparent;
    color: var(--vscode-menu-foreground, var(--vscode-editor-foreground));
    border: none;
    cursor: pointer;
    font-size: 0.78rem;
    font-family: var(--vscode-font-family);
    white-space: nowrap;
    text-align: left;
    width: 100%;
    transition: background 0.1s;
  }
  .actions-item:hover:not(:disabled) {
    background: var(--vscode-menu-selectionBackground, rgba(255,255,255,0.1));
    color: var(--vscode-menu-selectionForeground, var(--vscode-editor-foreground));
  }
  .actions-item:disabled {
    opacity: 0.4;
    cursor: default;
  }

  .actions-item-icon { font-size: 0.85rem; width: 1.1rem; text-align: center; }
  .actions-separator { border: none; border-top: 1px solid var(--vscode-menu-separatorBackground, rgba(128,128,128,0.35)); margin: 4px 8px; }

  .cert-header-left {
    display: flex;
    align-items: flex-start;
    gap: 0.75rem;
    min-width: 0;
  }

  .cert-icon { font-size: 1.9rem; line-height: 1; flex-shrink: 0; margin-top: 2px; }

  .cert-title { min-width: 0; }

  .cert-cn {
    margin: 0 0 0.3rem;
    font-size: 1.1rem;
    font-weight: 700;
    color: var(--vscode-editor-foreground);
    word-break: break-all;
  }

  .keystore-context {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 0.35rem;
    margin: -0.05rem 0 0.35rem;
    color: var(--vscode-descriptionForeground);
    font-size: 0.72rem;
  }

  .keystore-context-label {
    color: var(--vscode-descriptionForeground);
  }

  .keystore-context-alias {
    max-width: min(28rem, 55vw);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .cert-badges { display: flex; flex-wrap: wrap; gap: 0.3rem; }

  .meta-validity {
    display: inline-flex;
    align-items: center;
  }

  .meta-validity :global(.vi) {
    padding: 2px 7px;
    border-radius: 4px;
    font-size: 0.67rem;
    line-height: 1.2;
  }

  .meta-validity :global(.vi-icon) {
    font-size: 0.75rem;
  }

  .meta-badge {
    display: inline-block;
    padding: 2px 7px;
    border-radius: 4px;
    font-size: 0.67rem;
    font-weight: 600;
    letter-spacing: 0.04em;
    text-transform: uppercase;
  }

  .meta-badge.version {
    background: rgba(255,255,255,0.06);
    color: var(--vscode-descriptionForeground, #888);
    border: 1px solid rgba(255,255,255,0.09);
  }
  .meta-badge.format {
    background: rgba(166,227,161,0.12);
    color: #a6e3a1;
    border: 1px solid rgba(166,227,161,0.28);
  }
  .meta-badge.ca {
    background: rgba(148,130,209,0.18);
    color: #b4a7d6;
    border: 1px solid rgba(148,130,209,0.35);
  }
  .meta-badge.ee {
    background: rgba(137,220,235,0.12);
    color: #89dceb;
    border: 1px solid rgba(137,220,235,0.28);
  }
  .meta-badge.self {
    background: rgba(250,179,135,0.12);
    color: #fab387;
    border: 1px solid rgba(250,179,135,0.28);
  }

  .field-row {
    display: grid;
    grid-template-columns: 155px 1fr auto;
    align-items: baseline;
    padding: 0.28rem 0.7rem;
    gap: 0.5rem;
    border-bottom: 1px solid var(--vscode-panel-border, rgba(255,255,255,0.04));
  }

  .field-row:hover {
    background: var(--vscode-list-hoverBackground, rgba(255,255,255,0.03));
  }

  .field-row .fl {
    font-size: 0.7rem;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--vscode-descriptionForeground, #888);
    font-weight: 600;
    white-space: nowrap;
  }

  .field-row .fv {
    font-size: 0.82rem;
    color: var(--vscode-editor-foreground);
    word-break: break-word;
  }

  .field-row .fv.mono {
    font-family: var(--vscode-editor-font-family, 'Courier New', monospace);
    font-size: 0.76rem;
  }

  .serial-actions {
    display: inline-flex;
    align-items: center;
    gap: 0.3rem;
  }

  .serial-toggle-btn {
    padding-left: 0.42rem;
    padding-right: 0.42rem;
  }

  /* ── Key PEM block (public + private) ── */
  .key-pem-block {
    padding: 0.3rem 0.7rem 0.55rem;
    display: flex;
    flex-direction: column;
    gap: 0.4rem;
  }

  .key-pem-toolbar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    width: 100%;
    gap: 0.5rem;
    background: var(--vscode-sideBarSectionHeader-background, rgba(255,255,255,0.04));
    border: 1px solid var(--vscode-panel-border, rgba(255,255,255,0.08));
    border-radius: 4px;
    padding: 0.35rem 0.6rem;
    cursor: pointer;
    color: inherit;
    font-family: var(--vscode-font-family);
    text-align: left;
    transition: background 0.12s;
  }

  .key-pem-toolbar:hover {
    background: var(--vscode-list-hoverBackground, rgba(255,255,255,0.07));
  }

  .key-pem-left {
    display: flex;
    align-items: center;
    gap: 0.3rem;
  }

  .pem-chevron {
    font-size: 0.95rem;
    color: var(--vscode-descriptionForeground, #888);
    display: inline-block;
    line-height: 1;
    transition: transform 0.18s ease;
  }

  .key-btn-row {
    display: flex;
    gap: 0.3rem;
  }

  /* ── Raw PEM ── */
  .raw-pem-wrap { position: relative; }

  .raw-pem {
    margin: 0;
    padding: 0.7rem;
    font-family: var(--vscode-editor-font-family, 'Courier New', monospace);
    font-size: 0.7rem;
    white-space: pre-wrap;
    word-break: break-all;
    color: var(--vscode-editor-foreground);
    background: var(--vscode-input-background, rgba(0,0,0,0.18));
    border-radius: 4px;
    border: 1px solid var(--vscode-input-border, rgba(255,255,255,0.09));
    overflow-x: auto;
  }

  .private-key-pem {
    border-color: rgba(250, 179, 135, 0.3);
    background: rgba(250, 179, 135, 0.05);
  }

  .key-import-error {
    margin: 0.3rem 0.7rem 0.1rem;
    padding: 0.4rem 0.65rem;
    border-radius: 4px;
    font-size: 0.78rem;
    color: #fab387;
    background: rgba(250, 179, 135, 0.1);
    border: 1px solid rgba(250, 179, 135, 0.3);
  }

  .hex-dump {
    margin: 0;
    padding: 0.7rem;
    font-family: var(--vscode-editor-font-family, 'Courier New', monospace);
    font-size: 0.69rem;
    white-space: pre;
    word-break: normal;
    color: var(--vscode-editor-foreground);
    background: var(--vscode-input-background, rgba(0,0,0,0.18));
    border-radius: 4px;
    border: 1px solid var(--vscode-input-border, rgba(255,255,255,0.09));
    overflow-x: auto;
    line-height: 1.6;
  }

</style>
