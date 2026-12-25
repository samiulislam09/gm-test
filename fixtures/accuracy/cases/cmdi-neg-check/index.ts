import express from 'express';
import cp from 'node:child_process';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
app.get('/x', async (req, res) => {
const c=String(req.query.c); if(c.length===0) return res.end(); cp.exec('id '+c); res.end(); // @vuln cmdi
});
