// @safe sqli
import express from 'express';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
const COLS=['name','age'];
const ensureColumn=(c)=>{if(!COLS.includes(c)){throw new Error('bad column')}};
app.get('/x',async(req,res)=>{ensureColumn(req.query.sort);await db.query('select * from t order by '+req.query.sort);res.end()});
