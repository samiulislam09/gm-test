import express from 'express';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
function merge(t,s){for(const [k,v] of Object.entries(s)){if(v&&typeof v==='object'){t[k]=merge(t[k]||{},v)}else t[k]=v}return t} // @vuln proto
app.post('/x',(req,res)=>{merge({},req.body);res.end()});
