// @safe cmdi
import { execFile } from 'child_process';
import express from 'express';
const app = express();
app.use(express.json());
app.post('/ping', (req, res) => {
  execFile('ping', ['-c', '1', String(req.body.host)], (err, out) => res.send(out));
});
