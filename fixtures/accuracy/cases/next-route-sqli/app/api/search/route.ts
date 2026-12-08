import { Pool } from 'pg';
const pool = new Pool();
export async function GET(request: Request) {
  const q = new URL(request.url).searchParams.get('q');
  const r = await pool.query(`SELECT * FROM posts WHERE title LIKE '%${q}%'`); // @vuln sqli
  return Response.json(r.rows);
}
