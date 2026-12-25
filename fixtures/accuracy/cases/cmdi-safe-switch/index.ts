// @safe cmdi
import express from 'express';
import cp from 'node:child_process';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
app.get('/x', async (req, res) => {
let c; switch(req.query.c){case 'a':c='ls';break;default:c='pwd'} cp.exec(c); res.end();
});
