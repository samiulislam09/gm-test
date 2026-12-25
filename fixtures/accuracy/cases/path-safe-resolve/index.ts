// @safe path
import path from 'node:path';
import express from 'express';
import fs from 'node:fs';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
app.get('/x', async (req, res) => {
const p=path.resolve('/srv/files',String(req.query.f)); if(!p.startsWith('/srv/files'+path.sep)) return res.end(); res.end(fs.readFileSync(p));
});
