// @safe sqli
import { PrismaClient } from '@prisma/client';
const prisma=new PrismaClient();
import express from 'express';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
app.get('/x', async (req, res) => {
await prisma.$queryRaw`select * from t where n=${req.query.n}`; res.end();
});
