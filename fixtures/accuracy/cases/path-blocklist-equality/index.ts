import express from 'express';
import fs from 'node:fs';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
app.get('/x', async (req, res) => {
const f=req.query.f; if(f==='secret.txt') return res.status(403).end(); res.end(fs.readFileSync('/data/'+f)); // @vuln path
});
