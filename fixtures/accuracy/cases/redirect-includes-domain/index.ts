import express from 'express';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
app.get('/x', async (req, res) => {
const u=String(req.query.u); if(u.includes('//mysite.com')) return res.redirect(u); res.end(); // @vuln redirect
});
