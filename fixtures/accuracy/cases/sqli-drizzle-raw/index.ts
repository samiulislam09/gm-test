import { drizzle } from 'drizzle-orm/node-postgres';
import express from 'express';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
app.get('/x', async (req, res) => {
const d=drizzle(db); await d.execute(sql.raw("select * from t where n='"+req.query.n+"'")); res.end(); // @vuln sqli
});
