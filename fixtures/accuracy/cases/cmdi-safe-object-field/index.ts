// @safe cmdi
import { exec } from 'child_process';
import express from 'express';
const app = express();
app.use(express.json());
app.post('/job', (req, res) => {
  const job = { name: req.body.name, command: 'npm test' };
  exec(job.command);
  res.json({ queued: job.name });
});
