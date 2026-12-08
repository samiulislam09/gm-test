import mysql from 'mysql2/promise';
const db = mysql.createPool({});
export async function findOrders(status: string) {
  return db.query(`SELECT * FROM orders WHERE status = '${status}'`); // @vuln sqli
}
