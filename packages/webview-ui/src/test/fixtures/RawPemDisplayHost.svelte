<script lang="ts">
  import RawPemDisplay from '../../lib/RawPemDisplay.svelte';

  export let pem: string;
</script>

<RawPemDisplay {pem}>
  <button slot="actions" title="Test action">Copy</button>
</RawPemDisplay>
