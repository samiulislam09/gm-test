import { exec } from 'child_process';
import express from 'express';
const app = express();
app.use(express.json());
app.use((req: any, res, next) => { req.tool = req.headers['x-tool']; next(); });
app.get('/run', (req: any, res) => {
  exec(req.tool + ' --version'); // @vuln cmdi
  res.end();
});
