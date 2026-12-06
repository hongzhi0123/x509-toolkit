<script lang="ts">
  import { createEventDispatcher, onMount, tick } from 'svelte';
  import type { QwacConfig } from '../types';

  export let config: QwacConfig;

  const dispatch = createEventDispatcher<{
    save: QwacConfig;
    cancel: void;
  }>();

  const EU_NCAS = [
    { country: 'Austria', name: 'Financial Market Authority (FMA)', prefix: 'AT-FMA-' },
    { country: 'Belgium', name: 'National Bank of Belgium (NBB)', prefix: 'BE-NBB-' },
    { country: 'Bulgaria', name: 'Bulgarian National Bank (BNB)', prefix: 'BG-BNB-' },
    { country: 'Croatia', name: 'Croatian National Bank (HNB)', prefix: 'HR-HNB-' },
    { country: 'Cyprus', name: 'Central Bank of Cyprus (CBC)', prefix: 'CY-CBC-' },
    { country: 'Czechia', name: 'Czech National Bank (CNB)', prefix: 'CZ-CNB-' },
    { country: 'Denmark', name: 'Danish Financial Supervisory Authority (DFSA)', prefix: 'DK-DFSA-' },
    { country: 'Estonia', name: 'Finantsinspektsioon (FSA)', prefix: 'EE-FSA-' },
    { country: 'Finland', name: 'Finnish Financial Supervisory Authority (FIN-FSA)', prefix: 'FI-FIN-FSA-' },
    { country: 'France', name: 'Autorite de controle prudentiel et de resolution (ACPR)', prefix: 'FR-ACPR-' },
    { country: 'Germany', name: 'Federal Financial Supervisory Authority (BaFin)', prefix: 'DE-BAFIN-' },
    { country: 'Greece', name: 'Bank of Greece (BoG)', prefix: 'GR-BOG-' },
    { country: 'Hungary', name: 'Magyar Nemzeti Bank (MNB)', prefix: 'HU-MNB-' },
    { country: 'Ireland', name: 'Central Bank of Ireland (CBI)', prefix: 'IE-CBI-' },
    { country: 'Italy', name: 'Bank of Italy (BdI)', prefix: 'IT-BdI-' },
    { country: 'Latvia', name: 'Latvijas Banka', prefix: 'LV-LB-' },
    { country: 'Lithuania', name: 'Bank of Lithuania (BoL)', prefix: 'LT-BOL-' },
    { country: 'Luxembourg', name: 'Commission de surveillance du secteur financier (CSSF)', prefix: 'LU-CSSF-' },
    { country: 'Malta', name: 'Malta Financial Services Authority (MFSA)', prefix: 'MT-MFSA-' },
    { country: 'Netherlands', name: 'De Nederlandsche Bank (DNB)', prefix: 'NL-DNB-' },
    { country: 'Poland', name: 'Polish Financial Supervision Authority (KNF)', prefix: 'PL-KNF-' },
    { country: 'Portugal', name: 'Banco de Portugal (BdP)', prefix: 'PT-BDP-' },
    { country: 'Romania', name: 'National Bank of Romania (NBR)', prefix: 'RO-NBR-' },
    { country: 'Slovakia', name: 'National Bank of Slovakia (NBS)', prefix: 'SK-NBS-' },
    { country: 'Slovenia', name: 'Bank of Slovenia (Banka Slovenije)', prefix: 'SI-BS-' },
    { country: 'Spain', name: 'Bank of Spain (BdE)', prefix: 'ES-BdE-' },
    { country: 'Sweden', name: 'Swedish Financial Supervisory Authority (FI)', prefix: 'SE-FI-' },
  ] as const;

  const configuredNcaName = config.ncaName.replace(/^TEST\s+/i, '');
  const defaultNca = EU_NCAS.find(nca => nca.country === 'Germany') ?? EU_NCAS[0];
  const initialNca = EU_NCAS.find(nca => nca.name === configuredNcaName) ?? defaultNca;
  let ncaName = initialNca?.name ?? '';
  let ncaPrefix = initialNca?.prefix ?? '';
  let ncaNumber = initialNca && config.ncaId.startsWith(initialNca.prefix)
    ? config.ncaId.slice(initialNca.prefix.length)
    : '';
  let roles = { ...config.roles };
  let touched = false;

  $: ncaError = touched && !ncaName.trim() ? 'NCA name is required.' : '';
  $: ncaIdError = touched && !ncaNumber.trim()
    ? 'Enter the numeric part of the NCA ID.'
    : touched && !/^\d+$/.test(ncaNumber.trim())
      ? 'NCA ID must contain numbers only after the prefix.'
      : '';
  $: roleError = touched && !Object.values(roles).some(Boolean) ? 'Select at least one PSD2 role.' : '';

  let dialogEl: HTMLElement;

  onMount(() => {
    tick().then(() => dialogEl?.querySelector<HTMLInputElement>('input')?.focus());
  });

  function save(): void {
    touched = true;
    if (ncaError || ncaIdError || roleError) return;
    dispatch('save', {
      enabled: true,
      ncaName: `TEST ${ncaName.trim()}`,
      ncaId: `${ncaPrefix}${ncaNumber.trim()}`,
      roles: { ...roles },
    });
  }

  function selectNca(event: Event): void {
    const selectedName = (event.currentTarget as HTMLSelectElement).value;
    const selected = EU_NCAS.find(nca => nca.name === selectedName);
    ncaName = selected?.name ?? '';
    ncaPrefix = selected?.prefix ?? '';
    ncaNumber = '';
  }

  function cancel(): void {
    dispatch('cancel');
  }

  function isRoleSelected(key: string): boolean {
    return roles[key as keyof typeof roles];
  }

  function setRole(key: string, checked: boolean): void {
    roles = { ...roles, [key]: checked };
  }

  function isChecked(event: Event): boolean {
    return (event.currentTarget as HTMLInputElement).checked;
  }

  function handleKeydown(event: KeyboardEvent): void {
    if (event.key === 'Escape') {
      event.preventDefault();
      cancel();
    } else if (event.key === 'Enter' && (event.target as HTMLElement).tagName !== 'TEXTAREA') {
      event.preventDefault();
      save();
    }
  }
</script>

<!-- svelte-ignore a11y-click-events-have-key-events a11y-no-static-element-interactions -->
<div class="backdrop" on:click|self={cancel}>
  <!-- svelte-ignore a11y-no-noninteractive-element-interactions -->
  <div class="dialog" role="dialog" aria-modal="true" aria-labelledby="qwac-dialog-title" on:keydown={handleKeydown} bind:this={dialogEl}>
    <div class="dialog-header">
      <span class="dialog-icon" aria-hidden="true">🔐</span>
      <div>
        <h2 id="qwac-dialog-title">QWAC / PSD2 Profile</h2>
        <p>Qualified Website Authentication certificate details</p>
      </div>
    </div>

    <div class="notice">
      The certificate will include QC compliance, Website Authentication, and the selected PSD2 roles.
    </div>

    <label class="field">
      <span>NCA name <strong>*</strong></span>
      <select data-testid="qwac-nca-name" value={ncaName} class:error={!!ncaError} on:change={selectNca}>
        <option value="">Select the national competent authority</option>
        {#each EU_NCAS as nca}
          <option value={nca.name}>{nca.country} - {nca.name}</option>
        {/each}
      </select>
      {#if ncaError}<small class="error" role="alert">{ncaError}</small>{/if}
    </label>

    <label class="field">
      <span>NCA ID <strong>*</strong></span>
      <div class="nca-id-row">
        <span class="nca-prefix" data-testid="qwac-nca-prefix" aria-label="PSD2 NCA ID prefix">PSD{ncaPrefix || '...-'}</span>
        <input data-testid="qwac-nca-id" bind:value={ncaNumber} class:error={!!ncaIdError} autocomplete="off" inputmode="numeric" pattern="[0-9]*" placeholder="Number" aria-label="NCA ID number" />
      </div>
      {#if ncaIdError}<small class="error" role="alert">{ncaIdError}</small>{/if}
    </label>

    <fieldset>
      <legend>PSD2 roles</legend>
      {#each [
        ['accountServicing', 'PSP_AS — Account Servicing'],
        ['paymentInitiation', 'PSP_PI — Payment Initiation'],
        ['accountInformation', 'PSP_AI — Account Information'],
        ['cardBasedPayment', 'PSP_IC — Card-Based Payment Instruments'],
      ] as [key, label]}
        <label class="role">
          <input
            type="checkbox"
            data-testid="qwac-role-{key}"
            checked={isRoleSelected(key)}
            on:change={(event) => setRole(key, isChecked(event))}
          />
          {label}
        </label>
      {/each}
      {#if roleError}<small class="error" role="alert">{roleError}</small>{/if}
    </fieldset>

    <div class="footer">
      <button class="secondary" type="button" data-testid="qwac-cancel" on:click={cancel}>Cancel</button>
      <button class="primary" type="button" data-testid="qwac-save" on:click={save}>Apply QWAC Profile</button>
    </div>
  </div>
</div>

<style>
  .backdrop {
    position: fixed;
    inset: 0;
    z-index: 1000;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 1.5rem;
    background: rgba(0, 0, 0, 0.6);
    backdrop-filter: blur(3px);
  }
  .dialog {
    width: min(100%, 480px);
    box-sizing: border-box;
    padding: 1.5rem;
    display: flex;
    flex-direction: column;
    gap: 1rem;
    color: var(--vscode-foreground);
    background: var(--vscode-editorWidget-background, #252537);
    border: 1px solid var(--vscode-focusBorder, #007fd4);
    border-radius: 8px;
    box-shadow: 0 12px 40px rgba(0, 0, 0, 0.55);
  }
  .dialog-header { display: flex; align-items: flex-start; gap: 10px; }
  .dialog-icon { font-size: 1.5rem; line-height: 1; }
  h2 { margin: 0; font-size: 1.1rem; }
  .dialog-header p { margin: 4px 0 0; color: var(--vscode-descriptionForeground); font-size: 0.85rem; }
  .notice {
    padding: 9px 10px;
    color: var(--vscode-descriptionForeground);
    background: color-mix(in srgb, var(--vscode-focusBorder, #007fd4) 12%, transparent);
    border: 1px solid color-mix(in srgb, var(--vscode-focusBorder, #007fd4) 45%, transparent);
    border-radius: 3px;
    font-size: 0.85rem;
  }
  .field { display: flex; flex-direction: column; gap: 4px; }
  .field span, legend { font-size: 0.85rem; font-weight: 600; }
  .field strong { color: var(--vscode-errorForeground, #f14c4c); }
  input:not([type="checkbox"]), select {
    box-sizing: border-box;
    width: 100%;
    padding: 6px 8px;
    color: var(--vscode-input-foreground);
    background: var(--vscode-input-background);
    border: 1px solid var(--vscode-input-border, var(--vscode-widget-border, #555));
    border-radius: 2px;
    font: inherit;
  }
  select { color-scheme: dark; }
  .nca-id-row { display: grid; grid-template-columns: max-content minmax(110px, 0.55fr); gap: 6px; }
  .nca-prefix {
    display: inline-flex;
    align-items: center;
    min-height: 31px;
    padding: 0 8px;
    color: var(--vscode-descriptionForeground);
    background: var(--vscode-textCodeBlock-background, var(--vscode-input-background));
    border: 1px solid var(--vscode-widget-border, #555);
    border-radius: 2px;
    font-family: var(--vscode-editor-font-family, monospace);
    white-space: nowrap;
  }
  input[readonly] { opacity: 0.8; }
  input.error { border-color: var(--vscode-errorForeground, #f14c4c); }
  fieldset { display: flex; flex-direction: column; gap: 9px; margin: 0; padding: 10px; border: 1px solid var(--vscode-widget-border, #555); }
  legend { padding: 0 5px; }
  .role { display: flex; align-items: flex-start; gap: 8px; font-size: 0.88rem; cursor: pointer; }
  input[type="checkbox"] { margin-top: 2px; accent-color: var(--vscode-focusBorder, #007fd4); }
  .error { color: var(--vscode-errorForeground, #f14c4c); font-size: 0.78rem; }
  .footer { display: flex; justify-content: flex-end; gap: 8px; margin-top: 4px; }
  button { padding: 6px 12px; border: 0; border-radius: 2px; font: inherit; cursor: pointer; }
  .secondary { color: var(--vscode-button-secondaryForeground, #ccc); background: var(--vscode-button-secondaryBackground, #3a3d41); }
  .primary { color: var(--vscode-button-foreground, #fff); background: var(--vscode-button-background, #0e639c); }
  button:hover { filter: brightness(1.12); }
</style>
