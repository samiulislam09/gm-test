import mongoose from 'mongoose';
import express from 'express';
const app = express();
app.use(express.json());
const User = mongoose.model('User');
app.post('/register', async (req, res) => {
  const data = Object.assign({}, req.body);
  res.json(await User.create(data)); // @vuln mass
});
