// @safe ldap
import ldap from 'ldapjs';
import express from 'express';
const app = express();
app.use(express.json());
const client = ldap.createClient({ url: 'ldap://dir' });
app.get('/u', (req, res) => {
  client.search('ou=people,dc=x', { filter: new ldap.EqualityFilter({ attribute: 'uid', value: String(req.query.u) }) }, () => res.end());
});
