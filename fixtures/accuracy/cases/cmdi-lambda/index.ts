import express from 'express';
import cp from 'node:child_process';
import { Pool } from 'pg';
const db = new Pool();
const app = express();
app.use(express.json());
export const handler=async(event)=>{cp.exec('ls '+event.queryStringParameters.c);return {statusCode:200}}; // @vuln cmdi
