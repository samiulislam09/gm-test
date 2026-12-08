import mongoose from 'mongoose';
import express from 'express';
const app = express();
app.use(express.json());
const User = mongoose.model('User');
app.post('/register', async (req, res) => {
  res.json(await User.create(req.body)); // @vuln mass
});
