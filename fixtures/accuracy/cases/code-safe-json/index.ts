// @safe code
import express from 'express';
const app = express();
app.use(express.json());
app.post('/calc', (req, res) => {
  const data = JSON.parse(req.body.payload);
  res.json({ n: Number(data.n) * 2 });
});
