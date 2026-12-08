// @safe proto
import express from 'express';
const app = express();
app.use(express.json());
const store: Record<string, Record<string, unknown>> = Object.create(null);
app.post('/kv', (req, res) => {
  store[req.body.ns] ??= Object.create(null);
  store[req.body.ns][req.body.key] = req.body.value;
  res.end();
});
