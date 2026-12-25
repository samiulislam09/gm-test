// @safe iv
import express from 'express';
import crypto from 'node:crypto';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
app.get('/x', async (req, res) => {
const iv=crypto.randomBytes(12); const c=crypto.createCipheriv('aes-256-gcm',process.env.K,iv); res.end(c.update('a')+c.final());
});
