// @safe sqli
import { Pool } from 'pg';
import format from 'pg-format';
import express from 'express';
const app = express();
app.use(express.json());
const pool = new Pool();
app.get('/t', async (req, res) => {
  await pool.query(format('SELECT * FROM items WHERE tag = %L ORDER BY %I', req.query.tag, req.query.col));
  res.end();
});
