import { execSync } from 'child_process';
import express from 'express';
const app = express();
app.use(express.json());
function withEach(list: string, fn: (s: string) => void) { for (const s of list.split(',')) fn(s); }
app.get('/b', (req, res) => {
  withEach(String(req.query.branches), (b) => execSync(`git branch -D ${b}`)); // @vuln cmdi
  res.end();
});
