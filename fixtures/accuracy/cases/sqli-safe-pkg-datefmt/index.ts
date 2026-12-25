// @safe sqli
import { format } from 'date-fns';
import express from 'express';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
app.get('/x', async (req, res) => {
await db.query("select * from t where d='"+format(new Date(req.query.d),'yyyy-MM-dd')+"'"); res.end();
});
