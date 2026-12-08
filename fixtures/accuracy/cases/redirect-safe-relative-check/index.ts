// @safe redirect
import express from 'express';
const app = express();
app.use(express.json());
app.get('/done', (req, res) => {
  const next = String(req.query.next);
  if (!next.startsWith('/') || next.startsWith('//')) return res.redirect('/');
  res.redirect(next);
});
