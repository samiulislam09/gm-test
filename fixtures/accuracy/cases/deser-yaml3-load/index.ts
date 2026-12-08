import yaml from 'js-yaml';
import express from 'express';
const app = express();
app.use(express.json());
app.post('/import', (req, res) => {
  res.json(yaml.load(req.body.document)); // @vuln deser
});
