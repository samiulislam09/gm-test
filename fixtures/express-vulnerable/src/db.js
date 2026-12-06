const mysql = require('mysql2');
const db = mysql.createPool({ host: 'localhost', user: 'app', password: process.env.DB_PASSWORD });
module.exports = db;
