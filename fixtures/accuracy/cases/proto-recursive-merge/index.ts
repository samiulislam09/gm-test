import express from 'express';
const app = express();
app.use(express.json());
import { deepMerge } from './merge';
const config: any = {};
app.put('/config', (req, res) => { deepMerge(config, req.body); res.end(); });
