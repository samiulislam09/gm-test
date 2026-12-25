// @safe cmdi
import { z } from 'zod';
import express from 'express';
import cp from 'node:child_process';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
app.get('/x', async (req, res) => {
const c=z.enum(['a','b']).parse(req.query.c); cp.exec('run '+c); res.end();
});
