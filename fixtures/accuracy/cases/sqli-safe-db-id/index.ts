// @safe sqli
import express from 'express';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
app.get('/x', async (req, res) => {
const {rows}=await db.query('select id from u'); await db.query('delete from s where uid = '+rows[0].id); res.end();
});
