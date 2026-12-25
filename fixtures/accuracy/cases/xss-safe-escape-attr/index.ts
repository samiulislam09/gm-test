// @safe xss
import express from 'express';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
app.get('/x', async (req, res) => {
res.send('<a href="/s?q='+encodeURIComponent(req.query.q)+'">x</a>');
});
