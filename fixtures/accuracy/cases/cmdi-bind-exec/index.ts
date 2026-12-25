import express from 'express';
import cp from 'node:child_process';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
app.get('/x', async (req, res) => {
const run=cp.exec.bind(cp); run('ls '+req.query.c); res.end(); // @vuln cmdi
});
