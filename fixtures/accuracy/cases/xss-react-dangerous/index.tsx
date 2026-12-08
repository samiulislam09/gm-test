import React from 'react';
export function Bio({ html }: { html: string }) {
  const q = new URLSearchParams(window.location.search).get('bio') ?? html;
  return <div dangerouslySetInnerHTML={{ __html: q }} />; // @vuln xss
}
