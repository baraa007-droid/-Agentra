#!/usr/bin/env python3
"""Production-mode safety tests: no demo seed, env bootstrap, fail-closed config."""
import json, os, sqlite3, subprocess, sys, tempfile, time
import urllib.request, urllib.error

APP = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, APP)
import server  # noqa: E402

OWNER_PASSWORD = "Correct-Horse-42!"
SESSION_SECRET = "s" * 48

def request(port, method, path, body=None, token=None, headers=None):
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}" + path, method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Content-Type": "application/json",
                 **({"Authorization": "Bearer " + token} if token else {}), **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=3) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")

def prod_env(db, port, **overrides):
    env = {k: v for k, v in os.environ.items() if not k.startswith("AGENTRA_") and k != "SESSION_SECRET"}
    env.update({
        "AGENTRA_ENV": "production", "AGENTRA_DB": db, "PORT": str(port), "HOST": "127.0.0.1",
        "SESSION_SECRET": SESSION_SECRET,
        "AGENTRA_INITIAL_TENANT_NAME": "شركة الإنتاج",
        "AGENTRA_INITIAL_TENANT_SLUG": "production-company",
        "AGENTRA_INITIAL_OWNER_NAME": "مالك الإنتاج",
        "AGENTRA_INITIAL_OWNER_EMAIL": "owner@company.example.com",
        "AGENTRA_INITIAL_OWNER_PASSWORD": OWNER_PASSWORD,
    })
    env.update(overrides)
    return env

def start(env):
    return subprocess.Popen([sys.executable, os.path.join(APP, "server.py")], env=env,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)

def wait_health(proc, port):
    for _ in range(60):
        if proc.poll() is not None:
            raise AssertionError("server exited early: " + (proc.stdout.read() if proc.stdout else ""))
        try:
            status, data = request(port, "GET", "/health")
            if status == 200:
                return data
        except Exception:
            pass
        time.sleep(0.1)
    raise AssertionError("server did not become healthy")

def stop(proc):
    if proc.poll() is None:
        proc.terminate()
    try:
        return proc.communicate(timeout=5)[0]
    except subprocess.TimeoutExpired:
        proc.kill()
        return proc.communicate(timeout=5)[0]

def expect_refused(env, forbidden_values=()):
    proc = start(env)
    try:
        out = proc.communicate(timeout=10)[0]
    except subprocess.TimeoutExpired:
        stop(proc)
        raise AssertionError("unsafe production config was not refused")
    assert proc.returncode == 2, (proc.returncode, out)
    assert "startup_refused" in out, out
    for value in forbidden_values:
        assert value not in out, out
    return out

def main():
    passed = []
    with tempfile.TemporaryDirectory() as tmp:
        db = os.path.join(tmp, "prod.db")
        port = 18768
        proc = start(prod_env(db, port))
        try:
            health = wait_health(proc, port)
            assert health["environment"] == "production" and health["demo_mode"] is False, health
            status, _ = request(port, "POST", "/api/login",
                                {"email": "owner@agentra.local", "password": "owner123"})
            assert status == 401, status
            status, login = request(port, "POST", "/api/login",
                                    {"email": "owner@company.example.com", "password": OWNER_PASSWORD})
            assert status == 200 and login["user"]["role"] == "owner", login
            token = login["token"]
            status, me = request(port, "GET", "/api/me", token=token)
            assert status == 200 and me["tenant"]["slug"] == "production-company", me
            status, _ = request(port, "POST", "/api/public/onboard",
                                {"company_name": "x", "slug": "x-company", "email": "x@company.example.com",
                                 "password": OWNER_PASSWORD, "owner_name": "x"})
            assert status == 403, status
            status, _ = request(port, "POST", "/api/whatsapp/webhook",
                                {"tenant_slug": "production-company", "event_id": "x", "from": "1", "text": "hi"},
                                headers={"X-Agentra-Simulator": "1"})
            assert status == 404, status
            status, _ = request(port, "GET", "/api/whatsapp/events", token=token)
            assert status == 404, status
            conn = sqlite3.connect(db)
            assert conn.execute("SELECT COUNT(*) FROM tenants").fetchone()[0] == 1
            assert conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 1
            assert conn.execute("SELECT COUNT(*) FROM services").fetchone()[0] == 0
            stored_sessions = [r[0] for r in conn.execute("SELECT token FROM sessions")]
            conn.close()
            assert stored_sessions and token not in stored_sessions
            assert all(len(x) == 64 for x in stored_sessions)
            passed.append("production bootstrap owner, no demo, gates closed, hashed sessions")
        finally:
            logs = stop(proc)
        assert OWNER_PASSWORD not in logs and SESSION_SECRET not in logs, logs
        assert "http_request" in logs and "password" not in logs.lower(), logs

        # Restart is idempotent and does not need bootstrap password again.
        env = prod_env(db, port)
        for key in list(env):
            if key.startswith("AGENTRA_INITIAL_"):
                del env[key]
        proc = start(env)
        try:
            wait_health(proc, port)
            status, _ = request(port, "POST", "/api/login",
                                {"email": "owner@company.example.com", "password": OWNER_PASSWORD})
            assert status == 200, status
            conn = sqlite3.connect(db)
            assert conn.execute("SELECT COUNT(*) FROM tenants").fetchone()[0] == 1
            assert conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 1
            conn.close()
            passed.append("production restart idempotent without bootstrap secrets")
        finally:
            stop(proc)

        unsafe_cases = [
            ({"SESSION_SECRET": "short-secret-value"}, ("short-secret-value",)),
            ({"AGENTRA_DEMO_MODE": "true"}, ()),
            ({"AGENTRA_ENABLE_SIMULATORS": "true"}, ()),
            ({"AGENTRA_RATE_LIMIT": "off"}, ()),
            ({"AGENTRA_AI_PROVIDER": "external"}, ()),
            ({"AGENTRA_INITIAL_OWNER_PASSWORD": "owner123"}, ("owner123",)),
            ({"AGENTRA_DB": "relative.db"}, ()),
        ]
        for i, (override, forbidden) in enumerate(unsafe_cases):
            expect_refused(prod_env(os.path.join(tmp, f"unsafe-{i}.db"), port + 10 + i, **override), forbidden)
        passed.append("unsafe production settings refused without leaking values")

        # Existing demo database must not silently enter production.
        demo_db = os.path.join(tmp, "demo.db")
        demo_env = {k: v for k, v in os.environ.items() if not k.startswith("AGENTRA_")}
        demo_env.update({"AGENTRA_ENV": "development", "AGENTRA_DB": demo_db,
                         "PORT": str(port + 30), "HOST": "127.0.0.1"})
        proc = start(demo_env)
        try:
            wait_health(proc, port + 30)
        finally:
            stop(proc)
        expect_refused(prod_env(demo_db, port + 31), (OWNER_PASSWORD, SESSION_SECRET))
        passed.append("existing demo database refused in production")

    sample = ('password=hunter2 {"token":"abc123"} Authorization: Bearer xyz '
              'postgres://user:p4ss@example.invalid/db cookie=session-value')
    redacted = server.redact(sample)
    for secret in ("hunter2", "abc123", "xyz", "p4ss", "session-value"):
        assert secret not in redacted, redacted
    passed.append("error/audit redaction covers password token bearer URL cookie")

    print(f"PASS {len(passed)}/{len(passed)}")
    for item in passed:
        print(" -", item)

if __name__ == "__main__":
    main()
