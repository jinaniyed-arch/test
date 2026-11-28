"""
MyGold-compatible license verification server — Python 3.12, zero dependencies.

Reproduces POST /api/public/verify from https://mygold.squareweb.app/api/public/verify:
  - POST only, OPTIONS preflight, GET -> 405 Allow: POST, OPTIONS
  - X-Package-ID + X-Package-Token auth (optional X-Request-Time replay guard)
  - JSON body: hwid (or hwid_hash / machine_id), optional license_key
  - Identical CORS / cache / security header surface
  - Verbatim Portuguese error strings

Run:  python server.py
Seed: python seed.py
Test: python test.py
"""

import hashlib
import hmac
import json
import os
import re
import sys
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

BASE = Path(__file__).resolve().parent
DATA_DIR = Path(os.environ.get("DATA_DIR", BASE / "data"))
PACKAGES_FILE = DATA_DIR / "packages.json"
LICENSES_FILE = DATA_DIR / "licenses.json"
LOG_FILE = DATA_DIR / "verify.log"
PORT = int(os.environ.get("PORT", "3000"))
HOST = os.environ.get("HOST", "0.0.0.0")
ADMIN_TOKEN = os.environ.get("ADMIN_TOKEN", "change-me-admin-token")
REPLAY_WINDOW_MS = int(os.environ.get("REPLAY_WINDOW_MS", "300000"))

DATA_DIR.mkdir(parents=True, exist_ok=True)

_lock = threading.Lock()
_seen = {}


def load_json(path, fallback):
    try:
        return json.loads(path.read_text("utf-8"))
    except Exception:
        return fallback


def save_json(path, obj):
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(obj, indent=2, ensure_ascii=False) + "\n", "utf-8")
    tmp.replace(path)


packages = load_json(PACKAGES_FILE, {})
licenses = load_json(LICENSES_FILE, {})


def persist_packages():
    with _lock:
        save_json(PACKAGES_FILE, packages)


def persist_licenses():
    with _lock:
        save_json(LICENSES_FILE, licenses)


def sha256(value):
    return hashlib.sha256(str(value).encode("utf-8")).hexdigest()


def iso_now():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


# ---------------------------------------------------------------------------
# Startup seed — recreated on every boot so a restart never loses the keys.
# Override with env: SEED_PACKAGE_ID, SEED_PACKAGE_TOKEN, SEED_LICENSES
# (SEED_LICENSES format: "KEY1,KEY2:HWID2,KEY3" — ":HWID" binds a key).
# ---------------------------------------------------------------------------
def _seed_on_boot():
    pkg_id = os.environ.get("SEED_PACKAGE_ID", "PKG-DEMO-0001")
    token = os.environ.get("SEED_PACKAGE_TOKEN", "IYED-TOKEN-0001")
    if pkg_id not in packages:
        packages[pkg_id] = {
            "id": pkg_id, "token_hash": sha256(token), "name": "Demo Package",
            "active": True, "created_at": iso_now(),
        }
    specs = os.environ.get(
        "SEED_LICENSES", "IYED,DEMO-ACTIVE-0001,DEMO-BOUND-0001:DEMO-HWID-001"
    ).split(",")
    for spec in specs:
        parts = [s.strip() for s in spec.split(":")]
        key = parts[0]
        if not key or key in licenses:
            continue
        licenses[key] = {
            "package_id": pkg_id,
            "hwid": sha256(parts[1]) if len(parts) > 1 and parts[1] else None,
            "status": "active", "expires_at": None,
            "created_at": iso_now(), "last_seen": None,
        }
    save_json(PACKAGES_FILE, packages)
    save_json(LICENSES_FILE, licenses)


_seed_on_boot()


def log(line):
    entry = f"[{iso_now()}] {line}\n"
    with _lock:
        with LOG_FILE.open("a", encoding="utf-8") as fh:
            fh.write(entry)
    sys.stdout.write(entry)
    sys.stdout.flush()


SECURITY_HEADERS = {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Credentials": "true",
    "Access-Control-Allow-Headers": (
        "Content-Type, Authorization, X-Vendor-Token, X-API-Token, "
        "X-Package-ID, X-Package-Token, X-Request-Time"
    ),
    "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS",
    "Cache-Control": "no-store, no-cache, must-revalidate",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "X-Xss-Protection": "1; mode=block",
    "Strict-Transport-Security": "max-age=15552000; includeSubDomains; preload",
}


def prune_replay():
    cutoff = time.time() * 1000 - REPLAY_WINDOW_MS * 2
    with _lock:
        for key in [k for k, t in _seen.items() if t < cutoff]:
            del _seen[key]


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "MyGoldClone/1.0"

    def log_message(self, fmt, *args):
        pass

    def _headers(self, extra=None):
        for key, value in SECURITY_HEADERS.items():
            self.send_header(key, value)
        for key, value in (extra or {}).items():
            self.send_header(key, value)

    def _json(self, status, obj):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self._headers({
            "Content-Type": "application/json; charset=utf-8",
            "Content-Length": str(len(body)),
        })
        self.end_headers()
        self.wfile.write(body)

    def _read_body(self, max_bytes=65536):
        raw_len = self.headers.get("Content-Length")
        if not raw_len:
            return {}
        length = int(raw_len)
        if length > max_bytes:
            raise ValueError("body too large")
        data = self.rfile.read(length)
        if not data:
            return {}
        return json.loads(data.decode("utf-8"))

    def _check_replay(self):
        value = self.headers.get("X-Request-Time")
        if not value:
            return True
        try:
            ts = int(value)
        except ValueError:
            return False
        if abs(time.time() * 1000 - ts) > REPLAY_WINDOW_MS:
            return False
        key = f"{self.headers.get('X-Package-ID')}|{value}"
        with _lock:
            if key in _seen:
                return False
            _seen[key] = time.time() * 1000
        return True

    def _authenticate(self):
        pkg_id = self.headers.get("X-Package-ID")
        token = self.headers.get("X-Package-Token")
        if not pkg_id or not token:
            return None, ("package_id e package_token são obrigatórios", 401)
        pkg = packages.get(pkg_id)
        if not pkg:
            return None, ("package não encontrado", 401)
        if not pkg.get("active", True):
            return None, ("package desativado", 403)
        if not hmac.compare_digest(str(pkg.get("token_hash", "")), sha256(token)):
            return None, ("token inválido", 401)
        if not self._check_replay():
            return None, ("requisição expirada ou repetida", 401)
        return pkg, None

    def _verify(self, pkg, body):
        hwid = body.get("hwid") or body.get("hwid_hash") or body.get("machine_id")
        if not hwid:
            return 400, {"error": "hwid é obrigatório", "success": False}
        hwid_hash = sha256(hwid)
        key = body.get("license_key") or body.get("license") or body.get("key")

        if key:
            lic = licenses.get(key)
            if not lic:
                return 200, {"success": False, "valid": False, "reason": "license_not_found"}
            if lic.get("package_id") not in (pkg["id"], "*"):
                return 200, {"success": False, "valid": False, "reason": "package_mismatch"}
            if lic.get("status") == "revoked":
                return 200, {"success": False, "valid": False, "reason": "license_revoked"}
            expires = lic.get("expires_at")
            if lic.get("status") == "expired" or (expires and _parse_time(expires) < time.time()):
                return 200, {"success": False, "valid": False, "reason": "license_expired"}
            if lic.get("hwid") and lic["hwid"] != hwid_hash:
                return 200, {"success": False, "valid": False, "reason": "hwid_mismatch"}
            lic["last_seen"] = iso_now()
            persist_licenses()
            return 200, {
                "success": True, "valid": True, "license_key": key,
                "package_id": lic["package_id"], "status": lic["status"],
                "expires_at": lic.get("expires_at"), "hwid_bound": bool(lic.get("hwid")),
                "verified_at": iso_now(),
            }

        match = next(
            ((k, l) for k, l in licenses.items()
             if l.get("hwid") == hwid_hash and l.get("package_id") in (pkg["id"], "*")),
            None,
        )
        if not match:
            return 200, {"success": False, "valid": False, "reason": "no_license_for_hwid"}
        found_key, lic = match
        if lic.get("status") != "active":
            return 200, {"success": False, "valid": False, "reason": f"license_{lic.get('status')}"}
        expires = lic.get("expires_at")
        if expires and _parse_time(expires) < time.time():
            return 200, {"success": False, "valid": False, "reason": "license_expired"}
        lic["last_seen"] = iso_now()
        persist_licenses()
        return 200, {
            "success": True, "valid": True, "license_key": found_key,
            "package_id": lic["package_id"], "status": lic["status"],
            "expires_at": lic.get("expires_at"), "hwid_bound": True,
            "verified_at": iso_now(),
        }

    def _admin_ok(self):
        return self.headers.get("X-Admin-Token") == ADMIN_TOKEN

    def do_OPTIONS(self):
        self.send_response(204)
        self._headers({"Content-Length": "0"})
        self.end_headers()

    def do_GET(self):
        route = urlparse(self.path).path
        if route == "/health":
            self._json(200, {
                "status": "ok", "uptime_s": int(time.time() - _START),
                "packages": len(packages), "licenses": len(licenses),
            })
            return
        if route == "/api/public/verify":
            self.send_response(405)
            self._headers({"Allow": "POST, OPTIONS", "Content-Length": "0"})
            self.end_headers()
            return
        if route == "/api/admin/state":
            if not self._admin_ok():
                self._json(401, {"error": "admin unauthorized", "success": False})
                return
            self._json(200, {"success": True, "packages": packages, "licenses": licenses})
            return
        self._json(404, {"error": "not found", "success": False})

    def do_POST(self):
        route = urlparse(self.path).path

        if route == "/api/public/verify":
            try:
                body = self._read_body()
            except Exception as exc:
                self._json(400, {"error": str(exc), "success": False})
                return
            pkg, err = self._authenticate()
            if err:
                log(f'VERIFY DENY ip={self.client_address[0]} reason="{err[0]}"')
                self._json(err[1], {"error": err[0], "success": False})
                return
            status, obj = self._verify(pkg, body)
            log(
                f"VERIFY ip={self.client_address[0]} pkg={self.headers.get('X-Package-ID')} "
                f"hwid={body.get('hwid') or body.get('hwid_hash') or '-'} valid={obj.get('valid')}"
            )
            self._json(status, obj)
            return

        if not self._admin_ok():
            self._json(401, {"error": "admin unauthorized", "success": False})
            return

        try:
            body = self._read_body()
        except Exception as exc:
            self._json(400, {"error": str(exc), "success": False})
            return

        if route == "/api/admin/package":
            pkg_id = body.get("id") or hashlib.sha256(os.urandom(8)).hexdigest()[:16]
            token = body.get("token") or hashlib.sha256(os.urandom(24)).hexdigest()[:32]
            packages[pkg_id] = {
                "token_hash": sha256(token), "name": body.get("name", ""),
                "active": True, "created_at": iso_now(), "id": pkg_id,
            }
            persist_packages()
            self._json(200, {"success": True, "package_id": pkg_id, "package_token": token})
            return

        if route == "/api/admin/license":
            key = body.get("license_key") or hashlib.sha256(os.urandom(16)).hexdigest()[:32].upper()
            licenses[key] = {
                "package_id": body.get("package_id", "*"),
                "hwid": sha256(body["hwid"]) if body.get("hwid") else None,
                "status": body.get("status", "active"),
                "expires_at": body.get("expires_at"),
                "created_at": iso_now(), "last_seen": None,
            }
            persist_licenses()
            self._json(200, {"success": True, "license_key": key, **licenses[key]})
            return

        if route == "/api/admin/license/revoke":
            key = body.get("license_key")
            if key not in licenses:
                self._json(404, {"error": "license not found", "success": False})
                return
            licenses[key]["status"] = "revoked"
            persist_licenses()
            self._json(200, {"success": True, "license_key": key, "status": "revoked"})
            return

        self._json(404, {"error": "not found", "success": False})


def _parse_time(value):
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
    except Exception:
        return float("inf")


_START = time.time()


def main():
    prune_thread = threading.Thread(target=_prune_loop, daemon=True)
    prune_thread.start()
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    log(f"MyGold clone listening on http://{HOST}:{PORT}")
    log(f"admin token: {ADMIN_TOKEN}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


def _prune_loop():
    while True:
        time.sleep(60)
        prune_replay()


if __name__ == "__main__":
    main()
