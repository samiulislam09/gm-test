import express from 'express';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
app.get('/x', async (req, res) => {
const q = await db.query('select bio from u where id=$1',[1]); res.send('<p>'+q.rows[0].bio+'</p>'); // @vuln xss
});
