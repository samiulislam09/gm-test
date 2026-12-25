import express from 'express';
import cp from 'node:child_process';
import { EventEmitter } from 'node:events';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
class Q extends EventEmitter{constructor(){super();this.on('j',(c)=>cp.exec(c))} add(c){this.emit('j',c)}} // @vuln cmdi
const q=new Q();app.get('/x',(req,res)=>{q.add(req.query.c);res.end()});
