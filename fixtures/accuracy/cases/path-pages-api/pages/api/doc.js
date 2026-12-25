import fs from 'fs';
export default function handler(req,res){res.end(fs.readFileSync('./docs/'+req.query.name))} // @vuln path
