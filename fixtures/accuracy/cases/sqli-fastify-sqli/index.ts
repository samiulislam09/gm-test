import Fastify from 'fastify';
import {Pool} from 'pg';
const db=new Pool();
const fastify=Fastify();
fastify.get('/u',async(request,reply)=>{const {id}=request.query;return db.query('select * from u where id='+id)}); // @vuln sqli
