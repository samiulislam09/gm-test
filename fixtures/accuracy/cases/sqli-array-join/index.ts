import express from 'express';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
app.get('/x', async (req, res) => {
const p=['select * from t where n=']; p.push(req.query.n); await db.query(p.join('')); res.end(); // @vuln sqli
});
