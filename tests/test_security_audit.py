#!/usr/bin/env python3
"""Security-audit regressions: public ownership tokens, CSRF/origin,
logout revocation, malformed JSON, hashed booking tokens, upload bombs."""
import json, os, sqlite3, subprocess, sys, tempfile, time, urllib.request, urllib.error, zlib
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from integrations import extract_pdf, extract_docx
import io, zipfile

PORT = 18771
BASE = f"http://127.0.0.1:{PORT}"

def req(method, path, body=None, token=None, headers=None, raw=None):
    data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
    r = urllib.request.Request(BASE + path, method=method, data=data,
        headers={"Content-Type": "application/json",
                 **({"Authorization": "Bearer " + token} if token else {}), **(headers or {})})
    try:
        with urllib.request.urlopen(r) as resp:
            return resp.status, json.loads(resp.read() or b"{}"), resp.headers
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}"), e.headers

def main():
    passed = []
    # decompression / XML entity guards (unit level)
    bomb = b"%PDF-1.4\nstream\n" + zlib.compress(b"A" * 6_000_000) + b"\nendstream"
    try:
        extract_pdf(bomb); raise AssertionError("pdf bomb accepted")
    except ValueError:
        passed.append("pdf decompression cap")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("word/document.xml", '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e "boom">]><w:document/>')
    try:
        extract_docx(buf.getvalue()); raise AssertionError("docx entity accepted")
    except ValueError:
        passed.append("docx xml entity rejected")

    db = tempfile.mktemp(suffix=".db")
    env = {**os.environ, "PORT": str(PORT), "AGENTRA_DB": db}
    proc = subprocess.Popen([sys.executable, os.path.join(os.path.dirname(__file__), "..", "server.py")],
                            env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    try:
        for _ in range(50):
            try:
                s, _, _ = req("GET", "/health"); break
            except Exception:
                time.sleep(0.1)
        assert s == 200

        s, d, _ = req("POST", "/api/public/chat", {"tenant_slug": "madina", "name": "سارة",
                      "message": "تنظيف داخلي كم السعر؟"})
        assert s == 200 and d["conversation_token"], d
        conv, ctok = d["conversation_id"], d["conversation_token"]
        quote, qver = d["meta"]["quote_id"], d["meta"]["quote_version"]

        # IDOR: sequential conversation/quote ids alone are not ownership
        s, d, _ = req("POST", "/api/public/chat", {"tenant_slug": "madina", "conversation_id": conv,
                      "message": "بتنزلها لـ90 خصم؟"})
        assert s == 403, (s, d)
        s, d, _ = req("POST", "/api/public/accept", {"tenant_slug": "madina", "quote_id": quote,
                      "quote_version": qver, "idempotency_key": "idor-1"})
        assert s == 403, (s, d)
        passed.append("public conversation/quote IDOR blocked")

        # owner token works; booking token shown once, hash at rest, replay leaks nothing
        s, d, _ = req("POST", "/api/public/accept", {"tenant_slug": "madina", "quote_id": quote,
                      "quote_version": qver, "conversation_token": ctok, "idempotency_key": "sec-1"})
        assert s == 201 and d["booking"]["booking_token"], d
        raw_token = d["booking"]["booking_token"]
        conn = sqlite3.connect(db)
        stored = conn.execute("SELECT booking_token FROM bookings").fetchone()[0]
        stored_conv = conn.execute("SELECT access_token_hash FROM conversations WHERE id=?", (conv,)).fetchone()[0]
        conn.close()
        assert stored != raw_token and len(stored) == 64 and stored_conv != ctok
        s, d, _ = req("POST", "/api/public/accept", {"tenant_slug": "madina", "quote_id": quote,
                      "quote_version": qver, "conversation_token": ctok, "idempotency_key": "sec-1"})
        assert s == 200 and "booking_token" not in d["booking"], d
        passed.append("booking/conversation tokens hashed, replay does not leak")

        # cross-origin state change rejected even with a valid bearer token
        s, d, _ = req("POST", "/api/login", {"email": "owner@agentra.local", "password": "owner123"})
        assert s == 200; owner = d["token"]
        s, d, _ = req("POST", "/api/customers", {"name": "x"}, owner, {"Origin": "https://evil.example"})
        assert s == 403, (s, d)
        s, d, _ = req("POST", "/api/customers", {"name": "x"}, owner, {"Sec-Fetch-Site": "cross-site"})
        assert s == 403, (s, d)
        passed.append("cross-origin POST rejected")

        # malformed / non-object JSON is 422, never 500
        s, _, _ = req("POST", "/api/login", raw=b"{not json")
        assert s == 422, s
        s, _, _ = req("POST", "/api/login", raw=b"[1,2,3]")
        assert s == 422, s
        passed.append("malformed JSON 422")

        # logout revokes the server-side session
        s, _, _ = req("POST", "/api/logout", {}, owner)
        assert s == 200
        s, _, _ = req("GET", "/api/me", token=owner)
        assert s == 401, s
        passed.append("logout revokes session")

        # security headers present
        s, _, headers = req("GET", "/health")
        assert headers.get("X-Content-Type-Options") == "nosniff"
        assert "object-src 'none'" in (headers.get("Content-Security-Policy") or "")
        passed.append("security headers")

        print(f"PASS {len(passed)}/{len(passed)}")
        for item in passed:
            print(" -", item)
    finally:
        proc.terminate()
        try: os.unlink(db)
        except OSError: pass

if __name__ == "__main__":
    main()
