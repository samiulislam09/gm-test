// @safe path
import express from 'express';
import fs from 'node:fs';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
app.get('/x', async (req, res) => {
const files=new Map([['a','a.txt']]); const f=files.get(req.query.f); if(!f) return res.end(); res.end(fs.readFileSync('/d/'+f));
});
