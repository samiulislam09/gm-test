import express from 'express';
const app = express();
app.use(express.json());
import { findOrders } from './repo';
app.get('/o', async (req, res) => res.json(await findOrders(String(req.query.status))));
