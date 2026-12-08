// @safe nosql
import mongoose from 'mongoose';
import express from 'express';
const app = express();
app.use(express.json());
const User = mongoose.model('User');
app.post('/login', async (req, res) => {
  const u = await User.findOne({ email: String(req.body.email), password: String(req.body.password) });
  res.json({ ok: !!u });
});
