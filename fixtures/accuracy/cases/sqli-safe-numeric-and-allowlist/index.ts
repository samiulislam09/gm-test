// @safe sqli
import { Pool } from 'pg';
import express from 'express';
const app = express();
app.use(express.json());
const pool = new Pool();
const COLUMNS = new Set(['name', 'price', 'created_at']);
app.get('/p', async (req, res) => {
  const limit = Number.parseInt(String(req.query.limit), 10) || 20;
  const col = String(req.query.sort);
  if (!COLUMNS.has(col)) return res.status(400).end();
  const r = await pool.query(`SELECT * FROM products ORDER BY ${col} LIMIT ${limit}`);
  res.json(r.rows);
});
