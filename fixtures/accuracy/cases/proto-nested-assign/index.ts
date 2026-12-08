import express from 'express';
const app = express();
app.use(express.json());
const settings: any = {};
app.post('/settings', (req, res) => {
  settings[req.body.section][req.body.key] = req.body.value; // @vuln proto
  res.end();
});
