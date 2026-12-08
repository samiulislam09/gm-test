import express from 'express';
const app = express();
app.use(express.json());
import { download } from './files';
app.get('/dl/:name', download);
