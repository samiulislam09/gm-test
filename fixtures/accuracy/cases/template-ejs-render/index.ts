import ejs from 'ejs';
import express from 'express';
const app = express();
app.use(express.json());
app.post('/preview', (req, res) => {
  res.send(ejs.render(req.body.template, { user: 'x' })); // @vuln template
});
