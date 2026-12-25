import express from 'express';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
export const resolvers={Query:{user:(_p,args)=>db.query("select * from u where id='"+args.id+"'")}}; // @vuln sqli
