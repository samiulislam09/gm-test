import { Pool } from 'pg';
import express from 'express';
const app = express();
app.use(express.json());
const pool = new Pool();
app.get('/u', async (req, res) => {
  const r = await pool.query('SELECT * FROM users WHERE name = \'' + req.query.name + '\''); // @vuln sqli
  res.json(r.rows);
});
