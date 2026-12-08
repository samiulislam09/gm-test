import express from 'express';
const app = express();
app.use(express.json());
app.get('/login/done', (req, res) => {
  res.redirect(String(req.query.next)); // @vuln redirect
});
