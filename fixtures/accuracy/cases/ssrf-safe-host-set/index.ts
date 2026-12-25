// @safe ssrf
import express from 'express';
import axios from 'axios';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
const OK=new Set(['a.com','b.com']);
app.get('/x',async(req,res)=>{const u=String(req.query.u);const {hostname}=new URL(u);if(!OK.has(hostname))return res.status(400).end();const x=await axios.get(u);res.json(x.data)});
