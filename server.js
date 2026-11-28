'use strict';

// MyGold-compatible license verification server.
// Drop-in clone of POST /api/public/verify with the same auth chain,
// header surface, and response shapes. No external dependencies.

const http = require('http');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

// ---------------------------------------------------------------------------
// Config — all values overridable by environment
// ---------------------------------------------------------------------------
const PORT = parseInt(process.env.PORT || '3000', 10);
const HOST = process.env.HOST || '0.0.0.0';
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const PACKAGES_FILE = path.join(DATA_DIR, 'packages.json');
const LICENSES_FILE = path.join(DATA_DIR, 'licenses.json');
const LOG_FILE = path.join(DATA_DIR, 'verify.log');
const ADMIN_TOKEN = process.env.ADMIN_TOKEN || 'change-me-admin-token';
const REPLAY_WINDOW_MS = parseInt(process.env.REPLAY_WINDOW_MS || '300000', 10); // 5 min

fs.mkdirSync(DATA_DIR, { recursive: true });

// ---------------------------------------------------------------------------
// Persistent stores
// ---------------------------------------------------------------------------
function loadJSON(file, fallback) {
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch (_) {
    return fallback;
  }
}
function saveJSON(file, obj) {
  const tmp = file + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(obj, null, 2) + '\n', 'utf8');
  fs.renameSync(tmp, file);
}

let packages = loadJSON(PACKAGES_FILE, {});   // id -> { token_hash, name, active, created_at }
let licenses = loadJSON(LICENSES_FILE, {});   // license_key -> { package_id, hwid, status, expires_at, created_at, last_seen }

function persistPackages() { saveJSON(PACKAGES_FILE, packages); }
function persistLicenses() { saveJSON(LICENSES_FILE, licenses); }

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------
function sha256(s) { return crypto.createHash('sha256').update(String(s)).digest('hex'); }
function nowISO() { return new Date().toISOString(); }

// ---------------------------------------------------------------------------
// Startup seed — recreated on every boot so a restart never loses the keys.
// Override with env: SEED_PACKAGE_ID, SEED_PACKAGE_TOKEN, SEED_LICENSES
// (SEED_LICENSES format: "KEY1,KEY2:HWID2,KEY3" — ":HWID" binds a key).
// ---------------------------------------------------------------------------
(function seedOnBoot() {
  const id = process.env.SEED_PACKAGE_ID || 'PKG-DEMO-0001';
  const token = process.env.SEED_PACKAGE_TOKEN || 'IYED-TOKEN-0001';
  if (!packages[id]) {
    packages[id] = {
      id,
      token_hash: sha256(token),
      name: 'Demo Package',
      active: true,
      created_at: nowISO(),
    };
  }
  const specs = (process.env.SEED_LICENSES || 'IYED,DEMO-ACTIVE-0001,DEMO-BOUND-0001:DEMO-HWID-001').split(',');
  for (const spec of specs) {
    const [key, hwid] = spec.split(':').map((s) => s.trim());
    if (!key || licenses[key]) continue;
    licenses[key] = {
      package_id: id,
      hwid: hwid ? sha256(hwid) : null,
      status: 'active',
      expires_at: null,
      created_at: nowISO(),
      last_seen: null,
    };
  }
  persistPackages();
  persistLicenses();
})();

function log(line) {
  const entry = `[${nowISO()}] ${line}\n`;
  fs.appendFileSync(LOG_FILE, entry, 'utf8');
  process.stdout.write(entry);
}
function safeEqual(a, b) {
  const ba = Buffer.from(String(a));
  const bb = Buffer.from(String(b));
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}
function json(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
  });
  res.end(body);
}
function readBody(req, maxBytes = 65536) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (c) => {
      total += c.length;
      if (total > maxBytes) {
        reject(new Error('body too large'));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8');
      if (!raw) return resolve({});
      try { resolve(JSON.parse(raw)); }
      catch (_) { reject(new Error('invalid json')); }
    });
    req.on('error', reject);
  });
}

// Header set copied from the origin's responses.
const SECURITY_HEADERS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Credentials': 'true',
  'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Vendor-Token, X-API-Token, X-Package-ID, X-Package-Token, X-Request-Time',
  'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
  'Cache-Control': 'no-store, no-cache, must-revalidate',
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'X-Xss-Protection': '1; mode=block',
  'Strict-Transport-Security': 'max-age=15552000; includeSubDomains; preload',
};
function withHeaders(res, extra = {}) {
  for (const [k, v] of Object.entries(SECURITY_HEADERS)) res.setHeader(k, v);
  for (const [k, v] of Object.entries(extra)) res.setHeader(k, v);
}

// ---------------------------------------------------------------------------
// Replay protection (X-Request-Time)
// ---------------------------------------------------------------------------
const seenRequests = new Map(); // key -> timestamp; pruned periodically
setInterval(() => {
  const cutoff = Date.now() - REPLAY_WINDOW_MS * 2;
  for (const [k, t] of seenRequests) if (t < cutoff) seenRequests.delete(k);
}, 60000).unref();

function checkReplay(req) {
  const t = req.headers['x-request-time'];
  if (!t) return true; // optional on this surface
  const ts = parseInt(t, 10);
  if (!Number.isFinite(ts)) return false;
  if (Math.abs(Date.now() - ts) > REPLAY_WINDOW_MS) return false;
  const key = `${req.headers['x-package-id']}|${t}`;
  if (seenRequests.has(key)) return false;
  seenRequests.set(key, Date.now());
  return true;
}

// ---------------------------------------------------------------------------
// Auth chain — mirrors origin error strings exactly
// ---------------------------------------------------------------------------
function authenticate(req) {
  const id = req.headers['x-package-id'];
  const token = req.headers['x-package-token'];
  if (!id || !token) {
    return { err: 'package_id e package_token são obrigatórios', status: 401 };
  }
  const pkg = packages[id];
  if (!pkg) {
    return { err: 'package não encontrado', status: 401 };
  }
  if (!pkg.active) {
    return { err: 'package desativado', status: 403 };
  }
  if (!safeEqual(pkg.token_hash, sha256(token))) {
    return { err: 'token inválido', status: 401 };
  }
  if (!checkReplay(req)) {
    return { err: 'requisição expirada ou repetida', status: 401 };
  }
  return { pkg, id };
}

// ---------------------------------------------------------------------------
// Verification logic
// ---------------------------------------------------------------------------
function verify(pkg, body, packageId) {
  const pkgId = packageId || pkg.id;
  const hwid = body.hwid || body.hwid_hash || body.machine_id;
  if (!hwid) {
    return { status: 400, obj: { error: 'hwid é obrigatório', success: false } };
  }
  const licenseKey = body.license_key || body.license || body.key;
  const hwidHash = sha256(String(hwid));

  if (licenseKey) {
    const lic = licenses[licenseKey];
    if (!lic) {
      return { status: 200, obj: { success: false, valid: false, reason: 'license_not_found' } };
    }
    if (lic.package_id !== pkgId && lic.package_id !== '*') {
      return { status: 200, obj: { success: false, valid: false, reason: 'package_mismatch' } };
    }
    if (lic.status === 'revoked') {
      return { status: 200, obj: { success: false, valid: false, reason: 'license_revoked' } };
    }
    if (lic.status === 'expired' || (lic.expires_at && Date.parse(lic.expires_at) < Date.now())) {
      return { status: 200, obj: { success: false, valid: false, reason: 'license_expired' } };
    }
    if (lic.hwid && lic.hwid !== hwidHash) {
      return { status: 200, obj: { success: false, valid: false, reason: 'hwid_mismatch' } };
    }
    lic.last_seen = nowISO();
    persistLicenses();
    return {
      status: 200,
      obj: {
        success: true,
        valid: true,
        license_key: licenseKey,
        package_id: lic.package_id,
        status: lic.status,
        expires_at: lic.expires_at || null,
        hwid_bound: !!lic.hwid,
        verified_at: nowISO(),
      },
    };
  }

  // HWID-only lookup across licenses bound to this package.
  const match = Object.entries(licenses).find(
    ([, l]) => l.hwid === hwidHash && (l.package_id === pkgId || l.package_id === '*')
  );
  if (!match) {
    return { status: 200, obj: { success: false, valid: false, reason: 'no_license_for_hwid' } };
  }
  const [key, lic] = match;
  if (lic.status !== 'active') {
    return { status: 200, obj: { success: false, valid: false, reason: `license_${lic.status}` } };
  }
  if (lic.expires_at && Date.parse(lic.expires_at) < Date.now()) {
    return { status: 200, obj: { success: false, valid: false, reason: 'license_expired' } };
  }
  lic.last_seen = nowISO();
  persistLicenses();
  return {
    status: 200,
    obj: {
      success: true,
      valid: true,
      license_key: key,
      package_id: lic.package_id,
      status: lic.status,
      expires_at: lic.expires_at || null,
      hwid_bound: true,
      verified_at: nowISO(),
    },
  };
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------
const server = http.createServer(async (req, res) => {
  withHeaders(res);
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  const route = url.pathname;

  if (req.method === 'OPTIONS') {
    res.writeHead(204);
    res.end();
    return;
  }

  // ---- Public verify endpoint --------------------------------------------
  if (route === '/api/public/verify') {
    if (req.method !== 'POST') {
      res.writeHead(405, { Allow: 'POST, OPTIONS' });
      res.end();
      return;
    }
    let body;
    try { body = await readBody(req); }
    catch (e) {
      json(res, 400, { error: e.message, success: false });
      return;
    }
    const auth = authenticate(req);
    if (auth.err) {
      log(`VERIFY DENY ip=${req.socket.remoteAddress} reason="${auth.err}"`);
      json(res, auth.status, { error: auth.err, success: false });
      return;
    }
    const result = verify(auth.pkg, body, auth.id);
    log(`VERIFY ip=${req.socket.remoteAddress} pkg=${req.headers['x-package-id']} hwid=${body.hwid || body.hwid_hash || '-'} valid=${result.obj.valid}`);
    json(res, result.status, result.obj);
    return;
  }

  // ---- Health -------------------------------------------------------------
  if (route === '/health' && req.method === 'GET') {
    json(res, 200, { status: 'ok', uptime_s: Math.floor(process.uptime()), packages: Object.keys(packages).length, licenses: Object.keys(licenses).length });
    return;
  }

  // ---- Admin: create package ---------------------------------------------
  if (route === '/api/admin/package' && req.method === 'POST') {
    if (req.headers['x-admin-token'] !== ADMIN_TOKEN) {
      json(res, 401, { error: 'admin unauthorized', success: false });
      return;
    }
    let body;
    try { body = await readBody(req); } catch (_) { json(res, 400, { error: 'invalid json' }); return; }
    const id = body.id || crypto.randomBytes(8).toString('hex');
    const token = body.token || crypto.randomBytes(24).toString('base64url');
    packages[id] = { id, token_hash: sha256(token), name: body.name || '', active: true, created_at: nowISO() };
    persistPackages();
    json(res, 200, { success: true, package_id: id, package_token: token });
    return;
  }

  // ---- Admin: create license ---------------------------------------------
  if (route === '/api/admin/license' && req.method === 'POST') {
    if (req.headers['x-admin-token'] !== ADMIN_TOKEN) {
      json(res, 401, { error: 'admin unauthorized', success: false });
      return;
    }
    let body;
    try { body = await readBody(req); } catch (_) { json(res, 400, { error: 'invalid json' }); return; }
    const key = body.license_key || crypto.randomBytes(16).toString('hex').toUpperCase();
    licenses[key] = {
      package_id: body.package_id || '*',
      hwid: body.hwid ? sha256(String(body.hwid)) : null,
      status: body.status || 'active',
      expires_at: body.expires_at || null,
      created_at: nowISO(),
      last_seen: null,
    };
    persistLicenses();
    json(res, 200, { success: true, license_key: key, ...licenses[key] });
    return;
  }

  // ---- Admin: revoke license ---------------------------------------------
  if (route === '/api/admin/license/revoke' && req.method === 'POST') {
    if (req.headers['x-admin-token'] !== ADMIN_TOKEN) {
      json(res, 401, { error: 'admin unauthorized', success: false });
      return;
    }
    let body;
    try { body = await readBody(req); } catch (_) { json(res, 400, { error: 'invalid json' }); return; }
    const lic = licenses[body.license_key];
    if (!lic) { json(res, 404, { error: 'license not found', success: false }); return; }
    lic.status = 'revoked';
    persistLicenses();
    json(res, 200, { success: true, license_key: body.license_key, status: 'revoked' });
    return;
  }

  // ---- Admin: dump state --------------------------------------------------
  if (route === '/api/admin/state' && req.method === 'GET') {
    if (req.headers['x-admin-token'] !== ADMIN_TOKEN) {
      json(res, 401, { error: 'admin unauthorized', success: false });
      return;
    }
    json(res, 200, { success: true, packages, licenses });
    return;
  }

  json(res, 404, { error: 'not found', success: false });
});

server.listen(PORT, HOST, () => {
  log(`MyGold clone listening on http://${HOST}:${PORT}`);
  log(`admin token: ${ADMIN_TOKEN}`);
});

module.exports = { server, sha256 };
