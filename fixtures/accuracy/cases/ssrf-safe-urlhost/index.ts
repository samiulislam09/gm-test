// @safe ssrf
import express from 'express';
import axios from 'axios';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
app.get('/x', async (req, res) => {
const u=new URL(String(req.query.u)); if(u.hostname!=='api.example.com'||u.protocol!=='https:') return res.end(); const x=await axios.get(u.href); res.json(x.data);
});
