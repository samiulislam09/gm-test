// @safe proto
import express from 'express';
const app = express();
app.use(express.json());
function merge(t: any, s: any) {
  for (const k in s) {
    if (k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
    if (typeof s[k] === 'object') { t[k] = t[k] || {}; merge(t[k], s[k]); } else t[k] = s[k];
  }
}
app.put('/c', (req, res) => { merge({}, req.body); res.end(); });
