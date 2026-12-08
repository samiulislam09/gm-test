// @safe xss
import escapeHtml from 'escape-html';
import express from 'express';
const app = express();
app.use(express.json());
app.get('/hello', (req, res) => {
  res.send('<h1>Hello ' + escapeHtml(String(req.query.name)) + '</h1>');
});
