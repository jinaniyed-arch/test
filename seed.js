'use strict';

// Seeds one package and two licenses into the local stores.
// Run: node seed.js
// Prints the package id/token and license keys for use in test.js.

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const PACKAGES_FILE = path.join(DATA_DIR, 'packages.json');
const LICENSES_FILE = path.join(DATA_DIR, 'licenses.json');

fs.mkdirSync(DATA_DIR, { recursive: true });

function sha256(s) { return crypto.createHash('sha256').update(String(s)).digest('hex'); }
function load(f, d) { try { return JSON.parse(fs.readFileSync(f, 'utf8')); } catch (_) { return d; } }
function save(f, o) { fs.writeFileSync(f, JSON.stringify(o, null, 2) + '\n', 'utf8'); }

const packages = load(PACKAGES_FILE, {});
const licenses = load(LICENSES_FILE, {});

const packageId = process.env.SEED_PACKAGE_ID || 'PKG-DEMO-0001';
const packageToken = process.env.SEED_PACKAGE_TOKEN || crypto.randomBytes(18).toString('base64url');
const hwid = process.env.SEED_HWID || 'DEMO-HWID-001';

packages[packageId] = {
  token_hash: sha256(packageToken),
  name: 'Demo Package',
  active: true,
  created_at: new Date().toISOString(),
};

const activeKey = 'DEMO-ACTIVE-0001';
const boundKey = 'DEMO-BOUND-0001';

licenses[activeKey] = {
  package_id: packageId,
  hwid: null,
  status: 'active',
  expires_at: null,
  created_at: new Date().toISOString(),
  last_seen: null,
};
licenses[boundKey] = {
  package_id: packageId,
  hwid: sha256(hwid),
  status: 'active',
  expires_at: null,
  created_at: new Date().toISOString(),
  last_seen: null,
};

save(PACKAGES_FILE, packages);
save(LICENSES_FILE, licenses);

console.log(JSON.stringify({
  package_id: packageId,
  package_token: packageToken,
  hwid,
  licenses: [activeKey, boundKey],
}, null, 2));
