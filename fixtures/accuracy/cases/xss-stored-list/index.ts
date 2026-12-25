import express from 'express';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
app.get('/x', async (req, res) => {
const {rows}=await db.query('select n from c'); res.send('<ul>'+rows.map(x=>'<li>'+x.n+'</li>').join('')+'</ul>'); // @vuln xss
});
