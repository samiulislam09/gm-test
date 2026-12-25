import express from 'express';
import cp from 'node:child_process';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
app.get('/x', async (req, res) => {
const h=req.headers?.['x-cmd']; cp.exec(`echo ${h}`); res.end(); // @vuln cmdi
});
