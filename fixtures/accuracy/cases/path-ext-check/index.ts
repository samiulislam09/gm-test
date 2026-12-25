import path from 'node:path';
import express from 'express';
import fs from 'node:fs';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
app.get('/x', async (req, res) => {
const f=String(req.query.f); if(!['.png','.jpg'].includes(path.extname(f))) return res.end(); res.end(fs.readFileSync('/img/'+f)); // @vuln path
});
