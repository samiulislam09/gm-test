// @safe redirect
import express from 'express';
const app = express();
app.use(express.json());
app.post('/orders', (req, res) => {
  res.redirect('/orders/' + encodeURIComponent(String(req.body.id)));
});
app.get('/u/:id', (req, res) => res.redirect(`/users/${req.params.id}/profile`));
