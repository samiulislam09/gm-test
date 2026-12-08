// @safe xss
import express from 'express';
const app = express();
app.use(express.json());
app.get('/q', (req, res) => res.json({ q: req.query.q }));
app.get('/t', (req, res) => { res.type('text/plain'); res.json(String(req.query.t)); });
