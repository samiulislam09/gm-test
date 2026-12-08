// @safe cmdi
import { exec } from 'child_process';
import express from 'express';
const app = express();
app.use(express.json());
const TASKS: Record<string, string> = { build: 'npm run build', lint: 'npm run lint' };
app.post('/task', (req, res) => {
  const cmd = TASKS[req.body.task];
  if (!cmd) return res.status(400).end();
  exec(cmd);
  res.end();
});
