import express from 'express';
import axios from 'axios';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
async function get(u){const r=await axios.get(u);return r.data} // @vuln ssrf
app.get('/x',async(req,res)=>{res.json(await get('http://'+req.query.host+'/status'))});
