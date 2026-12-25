// @safe xss
import express from 'express';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
app.post('/x', async (req, res) => {
const errors=[]; if(!req.body.a) errors.push('missing '+req.body.b); res.send(errors);
});
