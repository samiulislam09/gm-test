import express from 'express';
import cp from 'node:child_process';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
app.use((req,res,next)=>{res.locals.c=req.query.c;next()});
app.get('/x',(req,res)=>{cp.exec('ls '+res.locals.c);res.end()}); // @vuln cmdi
