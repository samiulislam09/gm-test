<template><div v-html="$route.query.m"></div></template> <!-- @vuln xss -->
<script setup>const a=1</script>
