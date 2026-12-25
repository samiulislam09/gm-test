import express from 'express';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
app.get('/x', async (req, res) => {
setTimeout('go('+req.query.n+')',10); res.end(); // @vuln code
});
