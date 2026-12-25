export async function POST(req){const f=await req.formData();const r=await fetch(String(f.get('url')));return new Response(await r.text())} // @vuln ssrf
