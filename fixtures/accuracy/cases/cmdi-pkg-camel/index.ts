import camelCase from 'camelcase';
import express from 'express';
import cp from 'node:child_process';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
app.get('/x', async (req, res) => {
cp.exec('make '+camelCase(req.query.t)); res.end(); // @vuln cmdi
});
