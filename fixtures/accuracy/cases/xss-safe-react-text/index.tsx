// @safe xss
import React from 'react';
export function Greeting() {
  const name = new URLSearchParams(window.location.search).get('name');
  return <p>Hello {name}</p>;
}
