// @safe xss
import escapeHtml from 'escape-html';
import express from 'express';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
app.get('/x', async (req, res) => {
res.send(`<p>${escapeHtml(req.query.q)}</p>`);
});
