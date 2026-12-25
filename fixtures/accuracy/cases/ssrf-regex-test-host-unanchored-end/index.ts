import express from 'express';
import axios from 'axios';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
app.get('/x', async (req, res) => {
const u=String(req.query.u); if(!/^https:\/\/api\.example\.com/.test(u)) return res.end(); const x=await axios.get(u); res.json(x.data); // @vuln ssrf
});
