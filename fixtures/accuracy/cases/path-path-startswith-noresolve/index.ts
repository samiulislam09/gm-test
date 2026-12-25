import express from 'express';
import fs from 'node:fs';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
app.get('/x', async (req, res) => {
const p='/srv/files/'+req.query.f; if(!p.startsWith('/srv/files/')) return res.end(); res.end(fs.readFileSync(p)); // @vuln path
});
