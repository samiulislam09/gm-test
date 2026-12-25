import express from 'express';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
function checkId(id){if(!/^\d+$/.test(id)){console.error('bad id')}}
app.get('/x',async(req,res)=>{const id=String(req.query.id);checkId(id);await db.query('select * from t where id='+id);res.end()}); // @vuln sqli
