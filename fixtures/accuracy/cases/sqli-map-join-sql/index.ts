import express from 'express';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
app.post('/x', async (req, res) => {
const ids=req.body.ids.map(i=>"'"+i+"'").join(','); await db.query('delete from t where id in ('+ids+')'); res.end(); // @vuln sqli
});
