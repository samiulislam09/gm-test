import Koa from 'koa';
import {Pool} from 'pg';
const db=new Pool();
const app=new Koa();
app.use(async(ctx)=>{ctx.body=await db.query("select * from t where a='"+ctx.request.body.a+"'")}); // @vuln sqli
