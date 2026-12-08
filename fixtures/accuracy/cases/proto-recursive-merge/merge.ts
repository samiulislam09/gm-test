export function deepMerge(target: any, src: any) {
  for (const k of Object.keys(src)) {
    if (src[k] && typeof src[k] === 'object') { target[k] = target[k] || {}; deepMerge(target[k], src[k]); } // @vuln proto#merge
    else target[k] = src[k]; // @vuln proto#merge
  }
}
