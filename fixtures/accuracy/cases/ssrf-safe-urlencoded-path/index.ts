// @safe ssrf
import express from 'express';
import axios from 'axios';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
app.get('/x', async (req, res) => {
const x=await axios.get(`https://api.example.com/users/${encodeURIComponent(req.query.id)}`); res.json(x.data);
});
