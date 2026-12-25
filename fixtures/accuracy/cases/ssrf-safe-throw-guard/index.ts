// @safe ssrf
import express from 'express';
import axios from 'axios';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
function assertHost(u){const h=new URL(u).hostname;if(h!=='api.example.com')throw new Error('x')}
app.get('/x',async(req,res)=>{const u=String(req.query.u);assertHost(u);const x=await axios.get(u);res.json(x.data)});
