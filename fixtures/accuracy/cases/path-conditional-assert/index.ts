import express from 'express';
import fs from 'node:fs';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
function assertName(n,strict){if(strict&&!/^[a-z]+$/.test(n))throw new Error('bad')}
app.get('/x',(req,res)=>{const n=String(req.query.n);assertName(n,false);res.end(fs.readFileSync('/d/'+n))}); // @vuln path
