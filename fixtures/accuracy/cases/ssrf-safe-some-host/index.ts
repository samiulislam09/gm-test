// @safe ssrf
import express from 'express';
import axios from 'axios';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
const HOSTS=['a.com','b.com'];
app.get('/x',async(req,res)=>{const u=new URL(req.query.u);if(!HOSTS.some(h=>u.hostname===h))return res.end();const x=await axios.get(u.href);res.json(x.data)});
