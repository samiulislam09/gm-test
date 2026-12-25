import { PrismaClient } from '@prisma/client';
const prisma=new PrismaClient();
import express from 'express';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
app.get('/x', async (req, res) => {
const p=await prisma.post.findUnique({where:{id:1}}); res.send('<h1>'+p.title+'</h1>'); // @vuln xss
});
