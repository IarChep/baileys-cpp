// Benchmark servers in their own process (Node): WebSocket echo (ws / wss)
// and HTTP(S) with /small (1 KiB), /big (64 MiB) and POST /upload.
//   node servers.mjs PORT_WS PORT_WSS PORT_HTTP PORT_HTTPS CERT KEY
import wsPkg from '../tests/interop/node_modules/ws/index.js';
const { WebSocketServer } = wsPkg;
import http from 'node:http';
import https from 'node:https';
import fs from 'node:fs';
const [pws, pwss, phttp, phttps, certFile, keyFile] = process.argv.slice(2);
const tls = { cert: fs.readFileSync(certFile), key: fs.readFileSync(keyFile) };
const echo = (wss) => wss.on('connection', (ws) => ws.on('message', (d, isBinary) => ws.send(d, { binary: isBinary })));
echo(new WebSocketServer({ port: +pws, host: '127.0.0.1', perMessageDeflate: false, maxPayload: 1 << 30 }));
const s = https.createServer(tls);
echo(new WebSocketServer({ server: s, perMessageDeflate: false, maxPayload: 1 << 30 }));
s.listen(+pwss, '127.0.0.1');
const small = Buffer.alloc(1024, 115), big = Buffer.alloc(64 << 20, 122);
const handler = (req, res) => {
  if (req.method === 'POST') {
    let n = 0;
    req.on('data', (c) => (n += c.length));
    req.on('end', () => { res.writeHead(200, { 'Content-Length': 2 }); res.end('{}'); });
    return;
  }
  const body = req.url === '/big' ? big : small;
  res.writeHead(200, { 'Content-Length': body.length });
  res.end(body);
};
http.createServer(handler).listen(+phttp, '127.0.0.1');
https.createServer(tls, handler).listen(+phttps, '127.0.0.1');
console.log('ready');
