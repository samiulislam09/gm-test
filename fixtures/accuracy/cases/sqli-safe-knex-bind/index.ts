// @safe sqli
import Knex from 'knex';
const knex=Knex({});
import express from 'express';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
app.get('/x', async (req, res) => {
const x=await knex('t').whereRaw('n = ?',[req.query.n]); res.json(x);
});
