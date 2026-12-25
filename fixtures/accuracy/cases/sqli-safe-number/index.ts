// @safe sqli
import express from 'express';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
app.get('/x', async (req, res) => {
const n=Number(req.query.n); await db.query('select * from t limit '+n); res.end();
});
