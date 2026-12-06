<script lang="ts">
  import { createEventDispatcher } from 'svelte';
  import type { PublicKeyInfo } from '../types';
  import FieldRow from './FieldRow.svelte';
  import { formatHexLines, formatRsaModulus } from './valueFormat';

  type PublicKeySectionValue = Pick<PublicKeyInfo, 'algorithm' | 'keySize' | 'namedCurve' | 'modulus' | 'spki' | 'spkiPem'>;

  export let publicKey: PublicKeySectionValue;

  const dispatch = createEventDispatcher<{ copy: string }>();

  let modulusOpen = false;
  let spkiPemOpen = false;

  $: modulusDisplay = publicKey.modulus ? formatRsaModulus(publicKey.modulus) : '';
  $: modulusLines = formatHexLines(modulusDisplay);
</script>

<FieldRow label="Algorithm" value={publicKey.algorithm} />
{#if publicKey.keySize}
  <FieldRow label="Key Size" value="{publicKey.keySize} bits" />
{/if}
{#if publicKey.namedCurve}
  <FieldRow label="Named Curve" value={publicKey.namedCurve} />
{/if}
{#if publicKey.modulus}
  <div class="key-pem-block">
    <button class="key-pem-toolbar" on:click={() => modulusOpen = !modulusOpen} aria-expanded={modulusOpen}>
      <span class="key-pem-left">
        <span class="pem-chevron" style="transform: rotate({modulusOpen ? '270deg' : '90deg'})">›</span>
        <span class="fh-label">Modulus</span>
      </span>
      <button class="copy-btn" on:click|stopPropagation={() => dispatch('copy', modulusDisplay)} title="Copy modulus">⧉ Copy Hex</button>
    </button>
    {#if modulusOpen}
      <pre class="raw-pem">{modulusLines}</pre>
    {/if}
  </div>
{/if}
{#if publicKey.spkiPem}
  <div class="key-pem-block">
    <button class="key-pem-toolbar" on:click={() => spkiPemOpen = !spkiPemOpen} aria-expanded={spkiPemOpen}>
      <span class="key-pem-left">
        <span class="pem-chevron" style="transform: rotate({spkiPemOpen ? '270deg' : '90deg'})">›</span>
        <span class="fh-label">SPKI (Public Key)</span>
      </span>
      <div class="key-btn-row">
        <slot name="spki-actions" />
        <button class="copy-btn" on:click|stopPropagation={() => dispatch('copy', publicKey.spki)} title="Copy SPKI as hex">⧉ Copy Hex</button>
        <button class="copy-btn" on:click|stopPropagation={() => dispatch('copy', publicKey.spkiPem)} title="Copy SPKI as PEM">⧉ Copy PEM</button>
      </div>
    </button>
    {#if spkiPemOpen}
      <pre class="raw-pem">{publicKey.spkiPem}</pre>
    {/if}
  </div>
{/if}

<style>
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

  .fh-label {
    font-size: 0.68rem;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: var(--vscode-descriptionForeground, #888);
    font-weight: 600;
  }

  .key-btn-row {
    display: flex;
    gap: 0.3rem;
  }
</style>
