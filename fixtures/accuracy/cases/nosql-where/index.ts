import mongoose from 'mongoose';
import express from 'express';
const app = express();
app.use(express.json());
const Post = mongoose.model('Post');
app.get('/s', async (req, res) => {
  res.json(await Post.find({ $where: 'this.title == "' + req.query.t + '"' })); // @vuln nosql
});
