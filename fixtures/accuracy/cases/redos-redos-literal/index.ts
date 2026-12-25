import express from 'express';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
app.get('/x', async (req, res) => {
if(/^(a+)+$/.test(String(req.query.s))) res.end('y'); else res.end('n'); // @vuln redos
});
