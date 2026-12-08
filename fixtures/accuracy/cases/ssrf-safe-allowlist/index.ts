// @safe ssrf
import express from 'express';
const app = express();
app.use(express.json());
const ALLOWED = new Set(['https://a.example.com/feed', 'https://b.example.com/feed']);
app.get('/feed', async (req, res) => {
  const url = String(req.query.url);
  if (!ALLOWED.has(url)) return res.status(400).end();
  res.send(await (await fetch(url)).text());
});
