<script lang="ts">
  import { createEventDispatcher } from 'svelte';
  import type { SignatureInfo } from '../types';
  import FieldRow from './FieldRow.svelte';
  import { formatHexLines } from './valueFormat';

  export let signature: SignatureInfo;

  const dispatch = createEventDispatcher<{ copy: string }>();
  let valueOpen = false;

  $: signatureLines = formatHexLines(signature.value, 18);

  function copySignature(): void {
    dispatch('copy', signature.value);
  }
</script>

<FieldRow label="Algorithm" value={signature.algorithm} />
<div class="field-hex">
  <div class="signature-toolbar">
    <div class="signature-toggle">
      <button class="signature-expand" on:click={() => valueOpen = !valueOpen} aria-expanded={valueOpen}>
      <span class="signature-label">
        <span class="signature-chevron" style="transform: rotate({valueOpen ? '270deg' : '90deg'})">›</span>
        <span class="fh-label">Signature Value</span>
      </span>
      </button>
      <button class="copy-btn" on:click={copySignature} title="Copy signature as hex">⧉ Copy Hex</button>
    </div>
    {#if valueOpen}
      <pre class="raw-pem">{signatureLines}</pre>
    {/if}
  </div>
</div>

<style>
  .field-hex {
    padding: 0.3rem 0.7rem 0.55rem;
    display: flex;
    flex-direction: column;
    gap: 0.28rem;
  }

  .signature-toolbar {
    display: flex;
    flex-direction: column;
    gap: 0.4rem;
  }

  .signature-toggle {
    display: flex;
    align-items: center;
    justify-content: space-between;
    width: 100%;
    gap: 0.5rem;
    background: var(--vscode-sideBarSectionHeader-background, rgba(255,255,255,0.04));
    border: 1px solid var(--vscode-panel-border, rgba(255,255,255,0.08));
    border-radius: 4px;
    padding: 0.35rem 0.6rem;
    color: inherit;
  }

  .signature-expand {
    display: flex;
    align-items: center;
    flex: 1;
    gap: 0.5rem;
    padding: 0;
    background: none;
    border: none;
    cursor: pointer;
    color: inherit;
    font-family: var(--vscode-font-family);
    text-align: left;
  }

  .signature-toggle:hover {
    background: var(--vscode-list-hoverBackground, rgba(255,255,255,0.07));
  }

  .signature-label {
    display: flex;
    align-items: center;
    gap: 0.3rem;
  }

  .signature-chevron {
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
</style>
