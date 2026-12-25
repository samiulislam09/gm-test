import express from 'express';
import cp from 'node:child_process';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
app.get('/x', async (req, res) => {
let c; switch(req.query.a){case 'x':c='ls';break;default:c=req.query.a} cp.exec(c); res.end(); // @vuln cmdi
});
