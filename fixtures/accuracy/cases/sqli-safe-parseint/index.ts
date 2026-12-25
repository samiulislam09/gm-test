// @safe sqli
import express from 'express';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
app.get('/x', async (req, res) => {
await db.query('select * from t offset '+parseInt(req.query.p,10)*10); res.end();
});
