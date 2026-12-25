import express from 'express';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
app.get('/x', async (req, res) => {
const q=String(req.query.q).replace('<',''); res.send('<b>'+q+'</b>'); // @vuln xss
});
