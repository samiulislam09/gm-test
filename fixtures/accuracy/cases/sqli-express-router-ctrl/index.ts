import express from 'express';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
const ctrl={find:async(req,res)=>{const rows=await db.query('select * from p where s='+req.params.s);res.json(rows)}}; // @vuln sqli
const router=express.Router();router.get('/p/:s',ctrl.find);
