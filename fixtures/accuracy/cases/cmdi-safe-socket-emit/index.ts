// @safe cmdi
import express from 'express';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
export function f(socket){socket.on('done',(m)=>{console.log('d')});app.get('/x',(req,res)=>{socket.emit('done',req.query.c);res.end()})}
