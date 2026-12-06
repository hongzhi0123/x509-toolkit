<script lang="ts">
  import { createEventDispatcher } from 'svelte';
  import SectionCard from './SectionCard.svelte';
  import FieldRow from './FieldRow.svelte';
  import { formatDNForDisplay } from './dnDisplay';

  export type DistinguishedNameField = {
    label: string;
    value: string;
    copyable?: boolean;
    mono?: boolean;
  };

  export let title: string;
  export let icon = '';
  export let fields: DistinguishedNameField[] = [];
  export let rawDn: string | undefined = undefined;
  export let rawDnLabel = 'Full DN';

  const dispatch = createEventDispatcher<{ copy: string }>();
</script>

<SectionCard {title} {icon}>
  {#each fields as field}
    <FieldRow
      label={field.label}
      value={field.value}
      copyable={field.copyable ?? true}
      mono={field.mono ?? false}
      on:copy={() => dispatch('copy', field.value)}
    />
  {/each}
  {#if rawDn !== undefined}
    <FieldRow
      label={rawDnLabel}
      value={formatDNForDisplay(rawDn)}
      copyable
      mono
      on:copy={() => dispatch('copy', rawDn)}
    />
  {/if}
</SectionCard>
