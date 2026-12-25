import { marked } from 'marked';
import express from 'express';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
app.post('/x', async (req, res) => {
res.send('<article>'+marked.parse(req.body.md)+'</article>'); // @vuln xss
});
