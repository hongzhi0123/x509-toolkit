<script lang="ts">
  import { beforeUpdate, createEventDispatcher } from 'svelte';

  export let topOffset = 0;
  export let showTextEditorButton = false;
  export let resetKey: unknown = undefined;
  export let alternateViewLabel = 'OpenSSL-like View';
  export let standardViewLabel = 'Standard View';
  export let alternateViewTitle = 'Show OpenSSL-like text details';
  export let standardViewTitle = 'Back to standard details';
  export let headerTone: 'default' | 'warning' = 'default';

  const dispatch = createEventDispatcher<{ openAsTextEditor: void }>();

  let detailMode: 'standard' | 'alternate' = 'standard';
  let previousResetKey = resetKey;

  beforeUpdate(() => {
    if (resetKey !== previousResetKey) {
      previousResetKey = resetKey;
      detailMode = 'standard';
    }
  });

  function toggleDetailMode(): void {
    detailMode = detailMode === 'standard' ? 'alternate' : 'standard';
  }

  function backToStandardMode(): void {
    detailMode = 'standard';
  }

  function openAsTextEditor(): void {
    dispatch('openAsTextEditor');
  }
</script>

<div class="x509-view-shell">
  <div class="sticky-top" style="top: {topOffset}px">
    <header class="x509-header" class:warning={headerTone === 'warning'}>
      <div class="x509-header-left">
        <slot name="header-left" />
      </div>
      <div class="x509-header-right">
        <button
          class="header-action-btn"
          on:click={toggleDetailMode}
          title={detailMode === 'standard' ? alternateViewTitle : standardViewTitle}
        >
          {detailMode === 'standard' ? alternateViewLabel : standardViewLabel}
        </button>
        {#if showTextEditorButton}
          <button class="header-action-btn" on:click={openAsTextEditor} title="Reopen this file in the text editor">
            Open with Text Editor
          </button>
        {/if}
        <slot name="header-actions" />
      </div>
    </header>
    <slot name="summary" />
    <slot name="banner" />
  </div>

  <div class="sections">
    {#if detailMode === 'standard'}
      <slot name="standard" />
    {:else}
      <slot name="alternate" {backToStandardMode} />
    {/if}
  </div>
</div>

<style>
  .x509-view-shell {
    display: flex;
    flex-direction: column;
    font-family: var(--vscode-font-family);
    font-size: var(--vscode-font-size);
    color: var(--vscode-foreground);
  }

  .sticky-top {
    position: sticky;
    top: 0;
    z-index: 10;
    background: var(--vscode-sideBar-background, #181825);
  }

  .x509-header {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 1rem;
    padding: 1.1rem 1.4rem 0.9rem;
    background: var(--vscode-sideBar-background, #181825);
    border-bottom: 1px solid var(--vscode-panel-border, rgba(255,255,255,0.1));
    flex-wrap: wrap;
  }

  .x509-header.warning {
    background: color-mix(in srgb, var(--vscode-editorWarning-foreground, #cca700) 8%, var(--vscode-sideBar-background, #181825));
    border-bottom-color: color-mix(in srgb, var(--vscode-editorWarning-foreground, #cca700) 30%, transparent);
  }

  .x509-header-left {
    display: flex;
    align-items: flex-start;
    gap: 0.75rem;
    min-width: 0;
  }

  .x509-header-right {
    display: flex;
    align-items: flex-start;
    gap: 0.6rem;
    flex-shrink: 0;
  }

  .header-action-btn {
    display: inline-flex;
    align-items: center;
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

  .header-action-btn:hover {
    background: color-mix(in srgb, var(--vscode-focusBorder, #3794ff) 30%, var(--vscode-editor-background, #1e1e1e));
    border-color: var(--vscode-focusBorder, rgba(255,255,255,0.3));
  }

  .sections {
    padding: 0.9rem 1.1rem;
    display: flex;
    flex-direction: column;
    gap: 0.55rem;
  }

  :global(.x509-view-shell .raw-pem) {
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
</style>
