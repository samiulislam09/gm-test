<template><div id="a"/></template>
<script>
export default {
  methods: {
    show() { document.getElementById('a').innerHTML = window.location.search; } // @vuln xss
  }
}
</script>
