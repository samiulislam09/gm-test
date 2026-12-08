import express from 'express';
const app = express();
app.use(express.json());
import { ProductService } from './svc';
const svc = new ProductService();
app.get('/p', async (req, res) => res.json(await svc.list(req.query.order as string)));
