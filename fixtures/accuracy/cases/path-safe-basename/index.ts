// @safe path
import fs from 'fs';
import path from 'path';
import express from 'express';
const app = express();
app.use(express.json());
app.get('/avatar', (req, res) => {
  res.send(fs.readFileSync(path.join('/srv/avatars', path.basename(String(req.query.f)))));
});
