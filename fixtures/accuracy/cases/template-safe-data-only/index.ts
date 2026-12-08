// @safe template
import ejs from 'ejs';
import express from 'express';
const app = express();
app.use(express.json());
const TPL = '<p><%= name %></p>';
app.get('/p', (req, res) => {
  res.send(ejs.render(TPL, { name: req.query.name }));
});
