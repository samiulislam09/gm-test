// @safe path
import fs from 'fs';
import path from 'path';
import express from 'express';
const app = express();
app.use(express.json());
const BASE = path.resolve('/srv/files');
app.get('/file', (req, res) => {
  const p = path.resolve(BASE, String(req.query.name));
  if (!p.startsWith(BASE + path.sep)) return res.status(400).end();
  res.send(fs.readFileSync(p));
});
