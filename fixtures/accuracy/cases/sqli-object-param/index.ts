import express from 'express';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
function build({table,id}){return 'select * from '+table+' where id='+id}
app.get('/x',async(req,res)=>{await db.query(build({table:'t',id:req.query.id}));res.end()}); // @vuln sqli
