import express from 'express';
const app = express();
app.use(express.json());
app.get('/proxy', async (req, res) => {
  const r = await fetch(String(req.query.url)); // @vuln ssrf
  res.send(await r.text());
});
