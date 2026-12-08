import { Pool } from 'pg';
const pool = new Pool();
export class ProductService {
  async list(order: string) {
    const sql = 'SELECT * FROM products ORDER BY ' + order;
    return pool.query(sql); // @vuln sqli
  }
}
