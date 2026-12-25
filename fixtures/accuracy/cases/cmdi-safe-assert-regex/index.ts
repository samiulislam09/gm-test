// @safe cmdi
import express from 'express';
import cp from 'node:child_process';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
function assertName(n){if(typeof n!=='string'||!/^[a-z0-9-]+$/.test(n)){throw new TypeError('bad name')}}
app.get('/x',(req,res)=>{const n=req.query.n;assertName(n);cp.exec('run '+n);res.end()});
