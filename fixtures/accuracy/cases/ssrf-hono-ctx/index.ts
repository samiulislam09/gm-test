import {Hono} from 'hono';
const app=new Hono();
app.get('/p',async(c)=>{const u=c.req.query('u');const r=await fetch(u);return c.text(await r.text())}); // @vuln ssrf
