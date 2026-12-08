import mongoose from 'mongoose';
import express from 'express';
const app = express();
app.use(express.json());
const User = mongoose.model('User');
app.post('/login', async (req, res) => {
  const u = await User.findOne({ email: req.body.email, password: req.body.password }); // @vuln nosql
  res.json({ ok: !!u });
});
