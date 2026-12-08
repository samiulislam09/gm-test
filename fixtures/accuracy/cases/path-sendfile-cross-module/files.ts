import path from 'path';
export function download(req: any, res: any) {
  const p = path.resolve('uploads', req.params.name);
  res.sendFile(p); // @vuln path
}
