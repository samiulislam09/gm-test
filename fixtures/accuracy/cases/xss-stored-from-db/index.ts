import mongoose from 'mongoose';
import express from 'express';
const app = express();
app.use(express.json());
const Comment = mongoose.model('Comment');
app.get('/c/:id', async (req, res) => {
  const c: any = await Comment.findById(req.params.id);
  res.send('<p>' + c.text + '</p>'); // @vuln xss
});
