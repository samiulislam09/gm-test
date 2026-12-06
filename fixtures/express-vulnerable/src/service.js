const db = require('./db');

function buildQuery(id) {
  return 'SELECT * FROM users WHERE id = ' + id;
}

async function lookupUser(id) {
  return db.query(buildQuery(id));
}

module.exports = { lookupUser };
