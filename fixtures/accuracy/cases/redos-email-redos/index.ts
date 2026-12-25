import express from 'express';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
app.post('/x', async (req, res) => {
const ok=/^([a-zA-Z0-9]+[._-]?)*@x\.com$/.test(req.body.email); res.json({ok}); // @vuln redos
});
