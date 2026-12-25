import mysql from 'mysql2/promise';
const conn=mysql.createPool({});
import express from 'express';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
app.get('/x', async (req, res) => {
const [users]=await conn.query('select * from users'); for(const u of users){ await conn.query(`update log set who='${u.name}'`); } res.end(); // @vuln sqli
});
