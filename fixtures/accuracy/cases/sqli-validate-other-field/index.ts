import express from 'express';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
app.post('/x', async (req, res) => {
if(!/^\d+$/.test(req.body.id)) return res.end(); await db.query("update u set name='"+req.body.name+"' where id="+req.body.id); res.end(); // @vuln sqli
});
