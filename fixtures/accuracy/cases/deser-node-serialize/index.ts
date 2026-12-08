import serialize from 'node-serialize';
import express from 'express';
const app = express();
app.use(express.json());
app.get('/prefs', (req, res) => {
  const prefs = serialize.unserialize(Buffer.from(String(req.headers['x-prefs']), 'base64').toString()); // @vuln deser
  res.json(prefs);
});
