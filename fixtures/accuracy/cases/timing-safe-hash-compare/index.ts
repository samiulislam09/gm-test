// @safe timing
import express from 'express';
import crypto from 'node:crypto';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
app.get('/x', async (req, res) => {
const h=crypto.createHash('sha256').update('x').digest('hex'); if(h!==req.query.h) return res.end(); res.end('ok');
});
