// @safe xss
import express from 'express';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
app.get('/x', async (req, res) => {
res.json({q:req.query.q});
});
