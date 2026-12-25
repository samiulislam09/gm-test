import express from 'express';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
app.get('/x', async (req, res) => {
const n=req.query.n; try{ if(n!==''){ await db.query('select '+n); } }catch(e){} res.end(); // @vuln sqli
});
