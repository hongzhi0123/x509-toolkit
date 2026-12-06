<script lang="ts">
  export type SummaryMetric = {
    label: string;
    value: string | number;
  };

  export let metrics: SummaryMetric[] = [];
  export let tone: 'default' | 'warning' = 'default';
</script>

<div class:summary-bar-warning={tone === 'warning'} class="summary-bar">
  {#each metrics as metric}
    <div class="sum-item">
      <span class="sum-lbl">{metric.label}</span>
      <span class="sum-val">{metric.value}</span>
    </div>
  {/each}
</div>

<style>
  .summary-bar {
    display: flex;
    flex-wrap: wrap;
    background: var(--vscode-sideBar-background, #181825);
    border-bottom: 1px solid var(--vscode-panel-border, rgba(255,255,255,0.07));
  }

  .summary-bar-warning {
    background: color-mix(in srgb, var(--vscode-editorWarning-foreground, #cca700) 5%, var(--vscode-sideBar-background, #181825));
    border-bottom-color: color-mix(in srgb, var(--vscode-editorWarning-foreground, #cca700) 20%, transparent);
  }

  .sum-item {
    display: flex;
    flex-direction: column;
    padding: 0.55rem 1.1rem;
    border-right: 1px solid var(--vscode-panel-border, rgba(255,255,255,0.07));
    min-width: 90px;
  }

  .sum-lbl {
    font-size: 0.65rem;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: var(--vscode-descriptionForeground, #888);
    font-weight: 600;
  }

  .sum-val {
    font-size: 0.82rem;
    color: var(--vscode-editor-foreground);
    font-weight: 500;
  }
</style>
