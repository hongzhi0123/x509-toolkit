<script lang="ts">
  import { createEventDispatcher } from 'svelte';
  import type { CsrData } from '../types';
  import X509ViewShell from './X509ViewShell.svelte';
  import SectionCard from './SectionCard.svelte';
  import FieldRow from './FieldRow.svelte';
  import DistinguishedNameSection from './DistinguishedNameSection.svelte';
  import PublicKeySection from './PublicKeySection.svelte';
  import RawPemDisplay from './RawPemDisplay.svelte';
  import SummaryBar from './SummaryBar.svelte';
  import KeyDivider from './KeyDivider.svelte';
  import ExtensionsList from './ExtensionsList.svelte';
  import OpenSslLikeTextView from './OpenSslLikeTextView.svelte';
  import SignatureSection from './SignatureSection.svelte';

  export let csr: CsrData;
  export let showTextEditorButton = false;

  const dispatch = createEventDispatcher<{ copy: string; signCsr: void; saveCsr: void; saveKey: void; saveBoth: void; openAsTextEditor: void }>();

  function copyText(text: string): void {
    dispatch('copy', text);
  }

  function handleSignCsr(): void {
    dispatch('signCsr');
  }

  function saveCsr(): void { dispatch('saveCsr'); }
  function saveKey(): void { dispatch('saveKey'); }
  function saveBoth(): void { dispatch('saveBoth'); }
  function openAsTextEditor(): void { dispatch('openAsTextEditor'); }

  function subjectField(label: string, value: string | undefined): { label: string; value: string } | undefined {
    return value ? { label, value } : undefined;
  }

  $: subject = csr.subject;
  $: pk = csr.publicKey;
  $: subjectFields = [
    subjectField('Common Name', subject.commonName),
    subjectField('Organization', subject.organization),
    subjectField('Org. Unit', subject.organizationalUnit),
    subjectField('Country', subject.country),
    subjectField('State', subject.state),
    subjectField('Locality', subject.locality),
    subjectField('Email', subject.email),
  ].filter((field): field is { label: string; value: string } => field !== undefined);
  $: summaryMetrics = [
    { label: 'Signature', value: csr.signature.algorithm },
    ...(pk.keySize ? [{ label: 'Key Size', value: `${pk.keySize} bits` }] : []),
    ...(pk.namedCurve ? [{ label: 'Curve', value: pk.namedCurve }] : []),
    ...(subject.organization ? [{ label: 'Organization', value: subject.organization }] : []),
    ...(subject.country ? [{ label: 'Country', value: subject.country }] : []),
    ...(csr.extensions.length > 0 ? [{ label: 'Requested Ext.', value: csr.extensions.length }] : []),
  ];
</script>

<div class="csr-view">
  <X509ViewShell
    resetKey={csr}
    {showTextEditorButton}
    headerTone="warning"
    standardViewTitle="Back to standard CSR details"
    on:openAsTextEditor={openAsTextEditor}
  >
    <div slot="header-left" class="csr-header-left">
        <div class="csr-icon">✍️</div>
        <div class="csr-title">
          <h1 class="csr-cn">{subject.commonName ?? subject.raw}</h1>
          <div class="csr-badges">
            <span class="meta-badge csr-tag">CSR</span>
            <span class="meta-badge pending">Not Yet Signed</span>
          </div>
        </div>
    </div>

    <div slot="header-actions">
      <button class="export-btn sign-btn" on:click={handleSignCsr}>
        ✍ Sign this CSR…
      </button>
    </div>

    <!-- ── Summary bar ── -->
    <div slot="summary">
      <SummaryBar metrics={summaryMetrics} tone="warning" />
    </div>

    <!-- ── Unsaved banner (only when a private key is in memory) ── -->
    <div slot="banner">
      {#if csr.privateKeyDescription}
        <div class="unsaved-banner">
          <span class="unsaved-text">⚠ Not saved yet — the CSR and its private key are held in memory and will be lost when this panel closes.</span>
          <button class="export-btn sign-btn" on:click={saveBoth}>⤓ Save Both…</button>
        </div>
      {/if}
    </div>

    <!-- Subject -->
    <div slot="standard">
      <DistinguishedNameSection
        title="Subject"
        icon="📋"
        fields={subjectFields}
        rawDn={subject.raw}
        rawDnLabel="DN (raw)"
        on:copy={(e) => copyText(e.detail)}
      />

    <!-- Public Key -->
      <SectionCard title="Public Key" icon="🔑">
      <PublicKeySection
        publicKey={pk}
        on:copy={(e) => copyText(e.detail)}
      />
      </SectionCard>

    <!-- Requested Extensions -->
    {#if csr.extensions.length > 0}
        <SectionCard title="Requested Extensions ({csr.extensions.length})" icon="🧩">
        <ExtensionsList extensions={csr.extensions} on:copy={e => copyText(e.detail)} />
        </SectionCard>
    {/if}

      <SectionCard title="Signature" icon="✍️">
        <SignatureSection signature={csr.signature} on:copy={(e) => copyText(e.detail)} />
      </SectionCard>

    <!-- Raw CSR PEM (collapsed by default) -->
      <SectionCard title="Raw CSR (PEM)" icon="📄" collapsed={true}>
      <RawPemDisplay pem={csr.raw}>
        <div slot="actions" class="pem-toolbar">
          <button class="copy-btn" on:click={() => copyText(csr.raw)} title="Copy PEM">⧉ Copy PEM</button>
          <button class="copy-btn" on:click={saveCsr} title="Save CSR only">⤓ Save CSR only…</button>
        </div>
      </RawPemDisplay>
      </SectionCard>

    <!-- ── Private Key (separate artifact) ── -->
    {#if csr.privateKeyDescription}
        <KeyDivider />
        <SectionCard title="Private Key" icon="🗝️" variant="key">
        <FieldRow label="Key" value={csr.privateKeyDescription} />
        <p class="key-note">This is a separate artifact — it is never transmitted in the CSR. Use <em>Save Both…</em> above to save it.</p>
        </SectionCard>
    {/if}
    </div>
    <div slot="alternate" let:backToStandardMode>
      <OpenSslLikeTextView
        {csr}
        on:copy={(e) => copyText(e.detail)}
        on:back={backToStandardMode}
      />
    </div>
  </X509ViewShell>

</div>

<style>
  .csr-view {
    display: flex;
    flex-direction: column;
    font-family: var(--vscode-font-family);
    font-size: var(--vscode-font-size);
    color: var(--vscode-foreground);
  }

  .csr-header-left {
    display: flex;
    align-items: flex-start;
    gap: 0.75rem;
    min-width: 0;
  }

  .csr-icon { font-size: 1.9rem; line-height: 1; flex-shrink: 0; margin-top: 2px; }

  .csr-title { min-width: 0; }

  .csr-cn {
    margin: 0 0 0.3rem;
    font-size: 1.1rem;
    font-weight: 700;
    color: var(--vscode-editor-foreground);
    word-break: break-all;
  }

  .csr-badges { display: flex; flex-wrap: wrap; gap: 0.3rem; }

  .meta-badge {
    display: inline-block;
    padding: 2px 7px;
    border-radius: 4px;
    font-size: 0.67rem;
    font-weight: 600;
    letter-spacing: 0.04em;
    text-transform: uppercase;
  }

  .meta-badge.csr-tag {
    background: color-mix(in srgb, var(--vscode-editorWarning-foreground, #cca700) 25%, transparent);
    color: var(--vscode-editorWarning-foreground, #cca700);
    border: 1px solid color-mix(in srgb, var(--vscode-editorWarning-foreground, #cca700) 50%, transparent);
  }

  .meta-badge.pending {
    background: rgba(255,255,255,0.05);
    color: var(--vscode-descriptionForeground, #888);
    border: 1px solid rgba(255,255,255,0.09);
  }

  /* ── Export-style buttons ── */
  .export-btn {
    display: inline-flex;
    align-items: center;
    gap: 0.3rem;
    padding: 0.28rem 0.7rem;
    background: var(--vscode-button-secondaryBackground, rgba(255,255,255,0.07));
    color: var(--vscode-button-secondaryForeground, var(--vscode-editor-foreground));
    border: 1px solid var(--vscode-panel-border, rgba(255,255,255,0.15));
    border-radius: 4px;
    cursor: pointer;
    font-size: 0.75rem;
    font-family: var(--vscode-font-family);
    white-space: nowrap;
    transition: background 0.12s, border-color 0.12s;
  }

  .export-btn:hover {
    background: var(--vscode-button-secondaryHoverBackground, rgba(255,255,255,0.12));
    border-color: var(--vscode-focusBorder, rgba(255,255,255,0.3));
  }

  .sign-btn {
    background: var(--vscode-button-background, #0e639c);
    color: var(--vscode-button-foreground, #fff);
    border-color: transparent;
  }

  .sign-btn:hover {
    background: var(--vscode-button-hoverBackground, #1177bb);
    border-color: transparent;
  }

  /* ── PEM toolbar ── */
  .pem-toolbar {
    display: flex;
    gap: 0.4rem;
    padding: 0.5rem 0.7rem 0.4rem;
  }


  /* ── Unsaved banner ── */
  .unsaved-banner {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 1rem;
    flex-wrap: wrap;
    padding: 0.55rem 1.4rem;
    background: color-mix(in srgb, var(--vscode-editorWarning-foreground, #cca700) 10%, var(--vscode-sideBar-background, #181825));
    border-bottom: 1px solid color-mix(in srgb, var(--vscode-editorWarning-foreground, #cca700) 25%, transparent);
  }

  .unsaved-text {
    font-size: 0.78rem;
    color: var(--vscode-editorWarning-foreground, #cca700);
    flex: 1;
    min-width: 0;
  }

  /* ── Private key section internals ── */
  .key-note {
    margin: 0;
    padding: 0.35rem 0.7rem 0.55rem;
    font-size: 0.78rem;
    color: var(--vscode-descriptionForeground, #888);
    font-style: italic;
  }
</style>
