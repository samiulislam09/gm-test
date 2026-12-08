// @safe mass
import mongoose from 'mongoose';
import express from 'express';
const app = express();
app.use(express.json());
const User = mongoose.model('User');
app.post('/register', async (req, res) => {
  const { email, name } = req.body;
  res.json(await User.create({ email: String(email), name: String(name) }));
});
