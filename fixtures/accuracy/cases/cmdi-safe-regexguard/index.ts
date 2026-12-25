// @safe cmdi
import express from 'express';
import cp from 'node:child_process';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
app.get('/x', async (req, res) => {
const d=String(req.query.d); if(!/^[a-z0-9]+$/.test(d)) return res.end(); cp.exec('ls '+d); res.end();
});
