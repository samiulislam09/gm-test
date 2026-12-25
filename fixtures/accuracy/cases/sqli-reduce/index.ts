import express from 'express';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
app.get('/x', async (req, res) => {
const w=Object.entries(req.query).map(([k,v])=>k+"='"+v+"'").join(' and '); await db.query('select * from t where '+w); res.end(); // @vuln sqli
});
