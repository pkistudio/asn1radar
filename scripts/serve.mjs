import { createServer } from 'node:http';
import { readFileSync } from 'node:fs';
const site=readFileSync(new URL('../site/index.html',import.meta.url));
const port=Number(process.env.PORT || 4173);
const host=process.env.HOST || '127.0.0.1';
const routes=new Set(['/','/asn1radar/','/index.html','/asn1radar/index.html']);
createServer((req,res)=>{
  const url=req.url.split('?')[0];
  if (url==='/asn1radar') {res.writeHead(302,{Location:'/asn1radar/'}).end();return;}
  if (!routes.has(url)||!['GET','HEAD'].includes(req.method)) {res.writeHead(404).end();return;}
  res.writeHead(200,{'Content-Type':'text/html; charset=utf-8','Content-Length':site.length,'Cache-Control':'no-store'});
  res.end(req.method==='HEAD'?undefined:site);
}).listen(port,host,()=>console.log('ASN.1 Radar · http://'+host+':'+port+'/asn1radar/'));
