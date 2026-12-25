// @safe redos
import express from 'express';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
app.post('/x', async (req, res) => {
const ok=/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(String(req.body.e)); res.json({ok});
});
