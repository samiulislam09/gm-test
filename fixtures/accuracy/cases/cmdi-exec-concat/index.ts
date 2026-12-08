import { exec } from 'child_process';
import express from 'express';
const app = express();
app.use(express.json());
app.post('/ping', (req, res) => {
  exec('ping -c 1 ' + req.body.host, (err, out) => res.send(out)); // @vuln cmdi
});
