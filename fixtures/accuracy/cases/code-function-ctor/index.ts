import express from 'express';
const app = express();
app.use(express.json());
app.get('/f', (req, res) => {
  const fn = new Function('x', 'return ' + req.query.body); // @vuln code
  res.json(fn(1));
});
