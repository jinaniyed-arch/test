# MyGold verify clone

Standalone service reproducing `POST https://mygold.squareweb.app/api/public/verify`.
Python 3.12, zero dependencies. A Node 18 version (`server.js`, `seed.js`, `test.js`) is included for environments with Node installed.

## Contract reproduced

- **Method**: POST only (OPTIONS preflight → 204, GET → 405 with `Allow: POST, OPTIONS`)
- **Auth headers**: `X-Package-ID`, `X-Package-Token`; optional `X-Request-Time` (epoch ms, 5-minute replay window)
- **Body**: JSON — `hwid` (or `hwid_hash` / `machine_id`) plus optional `license_key` (or `license` / `key`)
- **Header surface**: identical CORS, cache, and security headers from the origin response
- **Error strings**: Portuguese, verbatim from the origin (`package_id e package_token são obrigatórios`, `package não encontrado`)

## Run

```bat
cd C:\Users\iyed\Documents\Server
python seed.py
set TEST_PACKAGE_TOKEN=<token printed by seed>
start python server.py
python test.py
```

Environment overrides: `PORT` (3000), `HOST` (0.0.0.0), `ADMIN_TOKEN`, `REPLAY_WINDOW_MS` (300000), `DATA_DIR`.

## Files

| file | role |
|---|---|
| `server.py` | HTTP service: verify route, auth chain, replay guard, admin endpoints |
| `seed.py` | Seeds one package and two licenses (generic + HWID-bound) |
| `test.py` | End-to-end probe of all response branches |
| `server.js` / `seed.js` / `test.js` | Node 18 equivalent of the above three |
| `package.json` | npm scripts for the Node variant |
| `data/` | `packages.json`, `licenses.json`, `verify.log` (created at first run) |

## Admin endpoints

All require `X-Admin-Token` header.

| route | method | purpose |
|---|---|---|
| `/api/admin/package` | POST | create package; body `id`, `token`, `name` (all optional) |
| `/api/admin/license` | POST | create license; body `license_key`, `package_id`, `hwid`, `status`, `expires_at` |
| `/api/admin/license/revoke` | POST | body `license_key` |
| `/api/admin/state` | GET | dump packages and licenses |

## Auto-seed on boot

Both variants recreate the package and licenses at startup, so a restart never loses the keys. Defaults:

| env var | default |
|---|---|
| `SEED_PACKAGE_ID` | `PKG-DEMO-0001` |
| `SEED_PACKAGE_TOKEN` | `IYED-TOKEN-0001` |
| `SEED_LICENSES` | `IYED,DEMO-ACTIVE-0001,DEMO-BOUND-0001:DEMO-HWID-001` |

`SEED_LICENSES` is a comma-separated list; `:HWID` binds a key to a machine. Existing keys are never overwritten.

## Notes

Python 3.12 standard library only; Node variant needs Node 18+. Replay cache is in-memory, pruned every 60s. Stores are atomic JSON rewrites. No TLS terminator included — put it behind a reverse proxy for HTTPS. `required: <valid package_id/package_token pair>` for verifying against the live origin; the seed pair only works against this clone. The Render deployment must be redeployed after editing `server.js` for the auto-seed to take effect there.
