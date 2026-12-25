// @safe cmdi
import express from 'express';
import cp from 'node:child_process';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
app.get('/x', async (req, res) => {
const map={a:'ls',b:'pwd'}; const c=map[req.query.a]; if(!c) return res.end(); cp.exec(c); res.end();
});
