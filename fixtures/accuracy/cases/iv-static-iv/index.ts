import express from 'express';
import crypto from 'node:crypto';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
app.get('/x', async (req, res) => {
const c=crypto.createCipheriv('aes-256-cbc',process.env.K,Buffer.alloc(16,0)); res.end(c.update('a')+c.final()); // @vuln iv
});
