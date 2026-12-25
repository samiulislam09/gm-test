// @safe proto
import express from 'express';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
app.post('/x', async (req, res) => {
const o=Object.create(null); o[req.body.k]={}; o[req.body.k][req.body.j]=1; res.end();
});
