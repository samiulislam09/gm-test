import express from 'express';
import crypto from 'node:crypto';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
app.get('/x', async (req, res) => {
const sig=crypto.createHmac('sha256',process.env.K).update('x').digest('hex'); if(sig===req.headers['x-sig']) res.end('ok'); else res.end(); // @vuln timing
});
