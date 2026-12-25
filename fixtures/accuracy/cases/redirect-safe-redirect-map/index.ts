// @safe redirect
import express from 'express';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
app.get('/x', async (req, res) => {
const m={home:'/',me:'/me'}; res.redirect(m[req.query.to]||'/');
});
