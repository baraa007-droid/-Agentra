#!/usr/bin/env python3
"""Tests: WhatsApp simulator F15, security headers, rate limit, pw upgrade, backup."""
import json, os, sqlite3, subprocess, sys, tempfile, time
import urllib.request, urllib.error

APP = os.path.join(os.path.dirname(__file__), "..")
PORT = 18767
BASE = f"http://127.0.0.1:{PORT}"

def req(method, path, body=None, token=None, headers=None):
    r = urllib.request.Request(BASE + path, method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Content-Type": "application/json",
                 **({"Authorization": "Bearer " + token} if token else {}), **(headers or {})})
    try:
        with urllib.request.urlopen(r) as resp:
            return resp.status, json.loads(resp.read() or b"{}"), dict(resp.headers)
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}"), dict(e.headers)

def main():
    db = tempfile.mktemp(suffix=".db")
    env = {**os.environ, "PORT": str(PORT), "AGENTRA_DB": db}
    proc = subprocess.Popen([sys.executable, os.path.join(APP, "server.py")], env=env,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    passed = []
    try:
        for _ in range(50):
            try:
                s, _, h = req("GET", "/health"); break
            except Exception:
                time.sleep(0.1)
        assert s == 200
        assert h.get("X-Content-Type-Options") == "nosniff" and h.get("X-Frame-Options") == "DENY"
        assert "frame-ancestors" in h.get("Content-Security-Policy", "")
        passed.append("security headers")

        s, d, _ = req("POST", "/api/login", {"email": "owner@agentra.local", "password": "owner123"})
        assert s == 200; token = d["token"]
        s, d, _ = req("GET", "/api/me", token=token)
        assert "pw_hash" not in json.dumps(d) and "salt" not in json.dumps(d)
        passed.append("no credential leak in /api/me")

        s, d, _ = req("GET", "/api/ai/status", token=token)
        assert d["provider"] == "deterministic" and d["requires_key"] is False and d["proposal_only"]
        passed.append("ai provider adapter deterministic default")

        # WhatsApp simulator: requires simulator header
        payload = {"tenant_slug": "madina", "event_id": "wa-1", "from": "970599000111",
                   "name": "سارة", "text": "بكم التنظيف الداخلي؟", "consent": True}
        s, _, _ = req("POST", "/api/whatsapp/webhook", payload)
        assert s == 403, s
        s, d, _ = req("POST", "/api/whatsapp/webhook", payload, headers={"X-Agentra-Simulator": "1"})
        assert s == 201 and "100" in d["reply"] and d["outbound_status"] == "simulated_sent", d
        # duplicate event not processed twice
        s, d, _ = req("POST", "/api/whatsapp/webhook", payload, headers={"X-Agentra-Simulator": "1"})
        assert s == 200 and d["duplicate"] is True, d
        passed.append("whatsapp simulator inbound + dedupe")

        # unknown outcome -> pending_verification, then verify resolves
        p2 = {**payload, "event_id": "wa-2", "text": "بدي موعد بكرا", "simulate_unknown": True}
        s, d, _ = req("POST", "/api/whatsapp/webhook", p2, headers={"X-Agentra-Simulator": "1"})
        assert d["outbound_status"] == "pending_verification", d
        s, events, _ = req("GET", "/api/whatsapp/events", token=token)
        pending = [e for e in events if e["status"] == "pending_verification"]
        assert len(pending) == 1, events
        s, d, _ = req("POST", f"/api/whatsapp/events/{pending[0]['id']}/verify", {"outcome": "sent"}, token)
        assert s == 200 and d["status"] == "simulated_sent", d
        passed.append("whatsapp pending_verification + verify")

        # outbound send: consent + 24h window enforced
        s, d, _ = req("POST", "/api/whatsapp/send", {"wa_id": "970599000111", "body": "تذكير بموعدك"}, token)
        assert s == 201 and d["status"] == "simulated_sent", d
        s, d, _ = req("POST", "/api/whatsapp/send", {"wa_id": "970500000000", "body": "مرحبا"}, token)
        assert s == 409 and d["error"] == "consent_required", d
        conn = sqlite3.connect(db)
        conn.execute("UPDATE wa_contacts SET last_inbound_at='2000-01-01T00:00:00Z'")
        conn.commit(); conn.close()
        s, d, _ = req("POST", "/api/whatsapp/send", {"wa_id": "970599000111", "body": "تذكير"}, token)
        assert s == 409 and d["error"] == "window_closed", d
        passed.append("whatsapp consent + 24h window")

        # password hash strength: fresh seed uses 210k iterations
        conn = sqlite3.connect(db)
        iters = [r[0] for r in conn.execute("SELECT pw_iterations FROM users")]
        conn.close()
        assert iters and all(i >= 210000 for i in iters), iters
        passed.append("pbkdf2 210k iterations")

        # audit redaction
        sys.path.insert(0, os.path.abspath(APP))
        os.environ["AGENTRA_DB"] = db
        import importlib, server
        importlib.reload(server)
        assert "hunter2" not in server.redact("password=hunter2 token=abc123")
        passed.append("secret redaction")

        # rate limit: login group 30/min
        codes = [req("POST", "/api/login", {"email": "x@x", "password": "y"})[0] for _ in range(35)]
        assert 429 in codes, codes
        passed.append("login rate limit 429")

        # backup + restore verification against this DB
        env2 = {**os.environ, "AGENTRA_DB": db}
        out = subprocess.run([sys.executable, os.path.join(APP, "tools", "backup.py"), "verify"],
                             env=env2, capture_output=True, text=True)
        assert out.returncode == 0 and "PASS" in out.stdout, out.stdout + out.stderr
        passed.append("backup/restore verify")

        print(f"PASS {len(passed)}/{len(passed)}")
        for p in passed:
            print(" -", p)
    finally:
        proc.terminate()
        try: os.unlink(db)
        except OSError: pass

if __name__ == "__main__":
    main()
