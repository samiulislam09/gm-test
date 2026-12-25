<script lang="ts">
import { onMount } from 'svelte';
onMount(() => { const next = new URLSearchParams(location.search).get('next'); location.href = next; }); // @vuln redirect
</script>
