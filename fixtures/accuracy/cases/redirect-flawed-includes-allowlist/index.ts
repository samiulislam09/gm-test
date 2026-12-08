import express from 'express';
const app = express();
app.use(express.json());
const ALLOWED = ['https://shop.example.com'];
app.get('/go', (req, res) => {
  const to = String(req.query.to);
  if (!ALLOWED.some((a) => to.includes(a))) return res.status(400).end();
  res.redirect(to); // @vuln redirect
});
