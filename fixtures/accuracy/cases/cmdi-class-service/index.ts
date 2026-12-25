import express from 'express';
import cp from 'node:child_process';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
class Jobs{constructor(cmd){this.cmd=cmd} run(){return cp.execSync('tar xf '+this.cmd)}} // @vuln cmdi
app.post('/x',(req,res)=>{const j=new Jobs(req.body.file);j.run();res.end()});
