<script lang="ts">
  export let pem: string;
</script>

<div class="raw-pem-wrap">
  <slot name="actions" />
  <pre class="raw-pem">{pem}</pre>
</div>

<style>
  .raw-pem-wrap {
    position: relative;
  }
</style>
