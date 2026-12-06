const express = require('express');
const { exec } = require('child_process');
const fs = require('fs');
const path = require('path');
const db = require('./db');
const { lookupUser } = require('./service');

const app = express();
app.use(express.json({ limit: '50mb' }));

app.get('/users', (req, res) => {
  const name = req.query.name;
  db.query(`SELECT * FROM users WHERE name = '${name}'`, (err, rows) => res.json(rows));
});

app.get('/safe-users', (req, res) => {
  db.query('SELECT * FROM users WHERE name = ?', [req.query.name], (err, rows) => res.json(rows));
});

app.post('/ping', (req, res) => {
  exec('ping -c 1 ' + req.body.host, (err, out) => res.send(out));
});

app.get('/file', (req, res) => {
  const p = path.join(__dirname, 'files', req.query.name);
  fs.readFile(p, 'utf8', (err, data) => res.send(data));
});

app.get('/file-safe', (req, res) => {
  const p = path.join(__dirname, 'files', path.basename(req.query.name));
  fs.readFile(p, 'utf8', (err, data) => res.json({ data }));
});

app.get('/hello', (req, res) => {
  res.send('<h1>Hello ' + req.query.name + '</h1>');
});

app.get('/go', (req, res) => {
  res.redirect(req.query.next);
});

app.get('/lookup/:id', async (req, res) => {
  const user = await lookupUser(req.params.id);
  res.json(user);
});

app.listen(3000);
