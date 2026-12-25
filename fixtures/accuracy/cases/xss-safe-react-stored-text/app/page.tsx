// @safe xss
import { Pool } from 'pg';
const db=new Pool();
export default async function P(){const {rows}=await db.query('select t from p');return <h1 title={rows[0].t}>{rows[0].t}</h1>}
