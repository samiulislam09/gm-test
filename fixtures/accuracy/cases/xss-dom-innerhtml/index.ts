const msg = new URLSearchParams(location.search).get('msg');
const el = document.getElementById('banner')!;
el.innerHTML = '<b>' + msg + '</b>'; // @vuln xss
