// @safe cmdi
import express from 'express';
import cp from 'node:child_process';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
app.get('/x', async (req, res) => {
const c=String(req.query.c); if(['a','b'].indexOf(c)===-1) return res.end(); cp.exec('run '+c); res.end();
});
