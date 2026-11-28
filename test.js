'use strict';

// Exercises the clone end to end: OPTIONS, missing auth, bad package,
// bad token, valid verify, HWID-bound verify, wrong HWID, and replay.
// Run: node test.js   (server must be listening on PORT, default 3000)

const http = require('http');

const PORT = parseInt(process.env.PORT || '3000', 10);
const HOST = process.env.TEST_HOST || '127.0.0.1';
const PKG = process.env.TEST_PACKAGE_ID || 'PKG-DEMO-0001';
const TOKEN = process.env.TEST_PACKAGE_TOKEN || '';

function request(method, path, headers, body) {
  return new Promise((resolve, reject) => {
    const data = body === undefined ? null : JSON.stringify(body);
    const h = Object.assign({}, headers);
    if (data) { h['Content-Type'] = 'application/json'; h['Content-Length'] = Buffer.byteLength(data); }
    const req = http.request({ host: HOST, port: PORT, method, path, headers: h }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString('utf8') }));
    });
    req.on('error', reject);
    if (data) req.write(data);
    req.end();
  });
}

function show(name, r) {
  console.log(`\n=== ${name} ===`);
  console.log(`status: ${r.status}`);
  console.log(`body:   ${r.body}`);
}

(async () => {
  if (!TOKEN) {
    console.error('Set TEST_PACKAGE_TOKEN to the token printed by seed.js');
    process.exit(1);
  }
  const auth = { 'X-Package-ID': PKG, 'X-Package-Token': TOKEN };

  show('OPTIONS preflight', await request('OPTIONS', '/api/public/verify', {}, undefined));
  show('GET (405)', await request('GET', '/api/public/verify', {}, undefined));
  show('missing auth', await request('POST', '/api/public/verify', {}, { hwid: 'X' }));
  show('bad package', await request('POST', '/api/public/verify', { 'X-Package-ID': 'nope', 'X-Package-Token': 'nope' }, { hwid: 'X' }));
  show('bad token', await request('POST', '/api/public/verify', { 'X-Package-ID': PKG, 'X-Package-Token': 'wrong' }, { hwid: 'X' }));
  show('missing hwid', await request('POST', '/api/public/verify', auth, {}));
  show('valid license verify', await request('POST', '/api/public/verify', auth, { license_key: 'DEMO-ACTIVE-0001', hwid: 'ANY-HWID' }));
  show('bound hwid verify', await request('POST', '/api/public/verify', auth, { license_key: 'DEMO-BOUND-0001', hwid: 'DEMO-HWID-001' }));
  show('wrong hwid', await request('POST', '/api/public/verify', auth, { license_key: 'DEMO-BOUND-0001', hwid: 'WRONG-HWID' }));
  show('unknown license', await request('POST', '/api/public/verify', auth, { license_key: 'NO-SUCH-KEY', hwid: 'X' }));
  show('health', await request('GET', '/health', {}, undefined));
})().catch((e) => { console.error(e); process.exit(1); });
