import express from 'express';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
app.get('/x', async (req, res) => {
console.log('login failed for '+req.query.user); res.end(); // @vuln log
});
