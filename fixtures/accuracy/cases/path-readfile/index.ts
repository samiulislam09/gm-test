import fs from 'fs';
import path from 'path';
import express from 'express';
const app = express();
app.use(express.json());
app.get('/file', (req, res) => {
  res.send(fs.readFileSync(path.join('/srv/files', String(req.query.name)))); // @vuln path
});
