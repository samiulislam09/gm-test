import express from 'express';
import cp from 'node:child_process';
import { EventEmitter } from 'node:events';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
const bus=new EventEmitter();
bus.on('job',(c)=>{cp.exec('ls '+c)}); // @vuln cmdi
app.get('/x',(req,res)=>{bus.emit('job',req.query.c);res.end()});
