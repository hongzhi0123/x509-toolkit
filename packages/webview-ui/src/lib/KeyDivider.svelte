<div class="key-divider">
  <span class="key-divider-label">🗝️ Private Key</span>
</div>

<style>
  .key-divider {
    display: flex;
    align-items: center;
    gap: 0.75rem;
    margin-top: 0.3rem;
    font-size: 0.72rem;
    font-weight: 600;
    letter-spacing: 0.04em;
    text-transform: uppercase;
  }

  .key-divider::before,
  .key-divider::after {
    content: '';
    flex: 1;
    height: 1px;
    background: color-mix(in srgb, var(--vscode-editorWarning-foreground, #cca700) 35%, transparent);
  }

  .key-divider-label {
    color: color-mix(in srgb, var(--vscode-editorWarning-foreground, #cca700) 85%, var(--vscode-descriptionForeground, #888));
    flex-shrink: 0;
  }
</style>
