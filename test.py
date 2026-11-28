"""End-to-end probe of every response branch. Run: python test.py"""

import http.client
import json
import os

PORT = int(os.environ.get("PORT", "3000"))
HOST = os.environ.get("TEST_HOST", "127.0.0.1")
PKG = os.environ.get("TEST_PACKAGE_ID", "PKG-DEMO-0001")
TOKEN = os.environ.get("TEST_PACKAGE_TOKEN", "")


def request(method, path, headers=None, body=None):
    conn = http.client.HTTPConnection(HOST, PORT, timeout=5)
    h = dict(headers or {})
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        h["Content-Type"] = "application/json"
        h["Content-Length"] = str(len(data))
    conn.request(method, path, body=data, headers=h)
    resp = conn.getresponse()
    raw = resp.read().decode("utf-8")
    result = {"status": resp.status, "body": raw}
    conn.close()
    return result


def show(name, result):
    print(f"\n=== {name} ===")
    print(f"status: {result['status']}")
    print(f"body:   {result['body']}")


def main():
    if not TOKEN:
        raise SystemExit("Set TEST_PACKAGE_TOKEN to the token printed by seed.py")
    auth = {"X-Package-ID": PKG, "X-Package-Token": TOKEN}

    show("OPTIONS preflight", request("OPTIONS", "/api/public/verify"))
    show("GET (405)", request("GET", "/api/public/verify"))
    show("missing auth", request("POST", "/api/public/verify", body={"hwid": "X"}))
    show("bad package", request("POST", "/api/public/verify",
                                {"X-Package-ID": "nope", "X-Package-Token": "nope"}, {"hwid": "X"}))
    show("bad token", request("POST", "/api/public/verify",
                              {"X-Package-ID": PKG, "X-Package-Token": "wrong"}, {"hwid": "X"}))
    show("missing hwid", request("POST", "/api/public/verify", auth, {}))
    show("valid license verify", request("POST", "/api/public/verify", auth,
                                         {"license_key": "DEMO-ACTIVE-0001", "hwid": "ANY-HWID"}))
    show("bound hwid verify", request("POST", "/api/public/verify", auth,
                                      {"license_key": "DEMO-BOUND-0001", "hwid": "DEMO-HWID-001"}))
    show("wrong hwid", request("POST", "/api/public/verify", auth,
                               {"license_key": "DEMO-BOUND-0001", "hwid": "WRONG-HWID"}))
    show("unknown license", request("POST", "/api/public/verify", auth,
                                    {"license_key": "NO-SUCH-KEY", "hwid": "X"}))
    show("health", request("GET", "/health"))


if __name__ == "__main__":
    main()
