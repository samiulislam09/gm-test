// @safe sqli
import express from 'express';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
app.get('/x', async (req, res) => {
const p=Math.max(1,parseInt(req.query.p)||1); await db.query('select * from t limit 10 offset '+(p-1)*10); res.end();
});
