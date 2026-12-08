// @safe ssrf
import axios from 'axios';
import express from 'express';
const app = express();
app.use(express.json());
const API = 'https://api.example.com/v2/';
app.get('/user', async (req, res) => {
  const r = await axios.get(API + 'users/' + encodeURIComponent(String(req.query.id)));
  res.json(r.data);
});
