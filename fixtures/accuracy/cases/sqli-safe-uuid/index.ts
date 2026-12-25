// @safe sqli
import express from 'express';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
app.get('/x', async (req, res) => {
const id=z.string().uuid().parse(req.query.id); await db.query("select * from t where id='"+id+"'"); res.end();
});
