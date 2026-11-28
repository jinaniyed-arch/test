"""Seed one package and two licenses. Run: python seed.py"""

import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path

BASE = Path(__file__).resolve().parent
DATA_DIR = Path(os.environ.get("DATA_DIR", BASE / "data"))
DATA_DIR.mkdir(parents=True, exist_ok=True)
PACKAGES_FILE = DATA_DIR / "packages.json"
LICENSES_FILE = DATA_DIR / "licenses.json"


def sha256(value):
    return hashlib.sha256(str(value).encode("utf-8")).hexdigest()


def iso_now():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def load(path, fallback):
    try:
        return json.loads(path.read_text("utf-8"))
    except Exception:
        return fallback


packages = load(PACKAGES_FILE, {})
licenses = load(LICENSES_FILE, {})

pkg_id = os.environ.get("SEED_PACKAGE_ID", "PKG-DEMO-0001")
token = os.environ.get("SEED_PACKAGE_TOKEN", hashlib.sha256(os.urandom(18)).hexdigest()[:32])
hwid = os.environ.get("SEED_HWID", "DEMO-HWID-001")

packages[pkg_id] = {
    "token_hash": sha256(token), "name": "Demo Package",
    "active": True, "created_at": iso_now(), "id": pkg_id,
}

licenses["DEMO-ACTIVE-0001"] = {
    "package_id": pkg_id, "hwid": None, "status": "active",
    "expires_at": None, "created_at": iso_now(), "last_seen": None,
}
licenses["DEMO-BOUND-0001"] = {
    "package_id": pkg_id, "hwid": sha256(hwid), "status": "active",
    "expires_at": None, "created_at": iso_now(), "last_seen": None,
}

PACKAGES_FILE.write_text(json.dumps(packages, indent=2, ensure_ascii=False) + "\n", "utf-8")
LICENSES_FILE.write_text(json.dumps(licenses, indent=2, ensure_ascii=False) + "\n", "utf-8")

print(json.dumps({
    "package_id": pkg_id, "package_token": token, "hwid": hwid,
    "licenses": ["DEMO-ACTIVE-0001", "DEMO-BOUND-0001"],
}, indent=2))
