<!-- @safe xss -->
<template><p>{{ q }}</p></template>
<script setup lang="ts">
import { computed } from 'vue';
import { useRoute } from 'vue-router';
const route = useRoute();
const q = computed(() => String(route.query.q ?? ''));
</script>
