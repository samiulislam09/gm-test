import express from 'express';
import crypto from 'node:crypto';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
function sign(b){return crypto.createHmac('sha256',process.env.K).update(b).digest('hex')}
app.post('/x',(req,res)=>{if(req.headers['x-sig']===sign(JSON.stringify(req.body)))res.end('ok');else res.end()}); // @vuln timing
