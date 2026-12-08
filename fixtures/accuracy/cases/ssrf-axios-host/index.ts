import axios from 'axios';
import express from 'express';
const app = express();
app.use(express.json());
app.post('/hook', async (req, res) => {
  await axios.post(`http://${req.body.host}/notify`, { ok: true }); // @vuln ssrf
  res.end();
});
