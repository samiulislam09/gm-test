// @safe sqli
import express from 'express';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
app.get('/x', async (req, res) => {
const cols={a:'name',b:'age'}; const c=cols[req.query.s]??'id'; await db.query('select * from t order by '+c); res.end();
});
