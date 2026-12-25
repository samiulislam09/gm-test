// @safe ssrf
import express from 'express';
import axios from 'axios';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
async function assertAllowed(u){const url=new URL(u);if(url.host!=='api.example.com'){throw new Error('no')}}
app.get('/x',async(req,res)=>{const u=String(req.query.u);await assertAllowed(u);const x=await axios.get(u);res.json(x.data)});
