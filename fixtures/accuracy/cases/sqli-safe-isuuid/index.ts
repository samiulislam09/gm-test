// @safe sqli
import validator from 'validator';
import express from 'express';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
app.get('/x', async (req, res) => {
const id=String(req.query.id); if(!validator.isUUID(id)) return res.end(); await db.query("select * from t where id='"+id+"'"); res.end();
});
