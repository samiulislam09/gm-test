import express from 'express';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
function isAllowed(u){return u.includes('example.com')}
app.get('/x',(req,res)=>{const u=String(req.query.u);if(!isAllowed(u))return res.end();res.redirect(u)}); // @vuln redirect
