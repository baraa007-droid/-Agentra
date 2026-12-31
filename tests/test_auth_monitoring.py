#!/usr/bin/env python3
"""Password reset, TOTP MFA + recovery codes, session policy, monitoring.

Reset delivery and alerts go to local mock webhooks; no real email,
account, or external service is touched.
"""
import base64, hashlib, hmac, json, os, sqlite3, subprocess, sys, tempfile
import threading, time, urllib.request, urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import server as srv
from integrations import send_smtp_email

PORT = 18773
METRICS_TOKEN = "metrics-" + "token-for-tests-0123456789"
HOOK_PORT = 18774
BASE = f"http://127.0.0.1:{PORT}"
RECEIVED = []


class HookHandler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        RECEIVED.append({"path": self.path, "raw": raw,
                         "signature": self.headers.get("X-Agentra-Signature"),
                         "event": self.headers.get("X-Agentra-Event"),
                         "body": json.loads(raw or b"{}")})
        body = b'{"ok":true}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def req(method, path, body=None, token=None, headers=None):
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(BASE + path, method=method, data=data,
        headers={"Content-Type": "application/json",
                 **({"Authorization": "Bearer " + token} if token else {}),
                 **(headers or {})})
    try:
        with urllib.request.urlopen(r) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def totp(secret, offset=0):
    return srv.totp_code(secret, int(time.time()) // 30 + offset)


def main():
    passed = []

    # --- unit: TOTP RFC 6238 vector + secret encryption + SMTP shape ---
    secret = base64.b32encode(b"12345678901234567890").decode().rstrip("=")
    assert srv.totp_code(secret, 1) == "287082"  # RFC 6238, T=59s
    enc = srv.encrypt_secret(secret)
    assert secret not in enc and srv.decrypt_secret(enc) == secret
    assert srv.decrypt_secret(enc[:-4] + "AAAA") is None
    sent = {}

    class FakeSMTP:
        def __init__(self, host, port, timeout=None):
            sent["host"], sent["port"] = host, port

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def starttls(self):
            sent["tls"] = True

        def login(self, user, password):
            sent["login"] = user

        def send_message(self, msg):
            sent["to"], sent["body"] = msg["To"], msg.get_content()

    send_smtp_email("smtp.example", 587, "u", "p", "from@example.com",
                    "to@example.com", "Reset", "token-here", smtp_factory=FakeSMTP)
    assert sent["tls"] and sent["to"] == "to@example.com" and "token-here" in sent["body"]
    passed.append("totp vector, encrypted secret, smtp delivery shape")

    # --- unit: unsafe config refused, alert webhook signed + cooldown ---
    for bad_env in ({"AGENTRA_ENV": "production", "AGENTRA_SESSION_TTL_HOURS": "48",
                     "AGENTRA_DB": "/tmp/x.db", "SESSION_SECRET": "s" * 40},
                    {"AGENTRA_SMTP_HOST": "smtp.example"},
                    {"AGENTRA_ENV": "production", "AGENTRA_METRICS_TOKEN": "short",
                     "AGENTRA_DB": "/tmp/x.db", "SESSION_SECRET": "s" * 40},
                    {"AGENTRA_SESSION_IDLE_MINUTES": "9999"}):
        try:
            srv.load_config(bad_env)
            raise AssertionError(f"unsafe config accepted: {bad_env}")
        except srv.ConfigError:
            pass
    passed.append("unsafe session/smtp/metrics config refused at startup")

    hook = ThreadingHTTPServer(("127.0.0.1", HOOK_PORT), HookHandler)
    threading.Thread(target=hook.serve_forever, daemon=True).start()
    os.environ["AGENTRA_ALERT_WEBHOOK_URL"] = f"http://127.0.0.1:{HOOK_PORT}/alert"
    os.environ["AGENTRA_ALERT_WEBHOOK_SECRET"] = "alert-hook-secret-123"
    assert srv.send_alert("unit_test_alert", "password=hunter2 detail")
    assert not srv.send_alert("unit_test_alert", "again")  # cooldown
    time.sleep(0.4)
    alerts = [r for r in RECEIVED if r["path"] == "/alert"]
    assert len(alerts) == 1 and alerts[0]["body"]["event"] == "unit_test_alert", alerts
    assert "hunter2" not in alerts[0]["raw"].decode()  # redacted
    sig = "sha256=" + hmac.new(b"alert-hook-secret-123", alerts[0]["raw"],
                               hashlib.sha256).hexdigest()
    assert hmac.compare_digest(alerts[0]["signature"], sig)
    passed.append("alert webhook signed, redacted, cooldown enforced")

    db = tempfile.mktemp(suffix=".db")
    env = {**os.environ, "PORT": str(PORT), "AGENTRA_DB": db,
           "AGENTRA_SESSION_MAX_PER_USER": "2",
           "AGENTRA_PASSWORD_RESET_WEBHOOK_URL": f"http://127.0.0.1:{HOOK_PORT}/reset",
           "AGENTRA_PASSWORD_RESET_WEBHOOK_SECRET": "reset-hook-secret-123",
           "AGENTRA_ALERT_WEBHOOK_URL": f"http://127.0.0.1:{HOOK_PORT}/alert",
           "AGENTRA_ALERT_WEBHOOK_SECRET": "alert-hook-secret-123",
           "AGENTRA_METRICS_TOKEN": METRICS_TOKEN}
    proc = subprocess.Popen([sys.executable, os.path.join(os.path.dirname(__file__), "..", "server.py")],
                            env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    try:
        for _ in range(50):
            try:
                s, ready = req("GET", "/ready")
                break
            except Exception:
                time.sleep(0.1)
        assert s == 200 and ready["status"] == "ready" and ready["checks"]["database"] == "ok", ready
        assert ready["password_reset_delivery"] == "webhook" and ready["alert_webhook_configured"]
        passed.append("/ready checks database and reports delivery/alert config")

        # metrics: anonymous rejected, token accepted, staff session rejected
        s, _ = req("GET", "/api/metrics")
        assert s == 401, s
        s, m = req("GET", "/api/metrics", token=METRICS_TOKEN)
        assert s == 200 and m["database"] == "ok" and m["session_policy"]["max_per_user"] == 2, m
        s, d = req("POST", "/api/login", {"email": "staff@agentra.local", "password": "staff123"})
        assert s == 200
        s, _ = req("GET", "/api/metrics", token=d["token"])
        assert s == 403, s
        passed.append("/api/metrics requires metrics token or owner/auditor")

        # --- password reset: no enumeration, signed delivery, hashed, one-time ---
        s1, unknown = req("POST", "/api/password-reset/request", {"email": "nobody@example.com"})
        s2, known = req("POST", "/api/password-reset/request", {"email": "manager@agentra.local"})
        assert s1 == s2 == 202 and unknown == known, (unknown, known)
        time.sleep(0.2)
        resets = [r for r in RECEIVED if r["path"] == "/reset"]
        assert len(resets) == 1 and resets[0]["body"]["email"] == "manager@agentra.local", resets
        expected_sig = "sha256=" + hmac.new(b"reset-hook-secret-123", resets[0]["raw"],
                                            hashlib.sha256).hexdigest()
        assert hmac.compare_digest(resets[0]["signature"], expected_sig)
        reset_token = resets[0]["body"]["token"]
        conn = sqlite3.connect(db)
        stored = conn.execute("SELECT token_hash FROM password_reset_tokens").fetchone()[0]
        assert stored != reset_token and len(stored) == 64
        conn.close()
        passed.append("reset request generic, signed webhook delivery, token hashed at rest")

        # weak password rejected without consuming; valid reset revokes sessions
        s, mgr = req("POST", "/api/login", {"email": "manager@agentra.local", "password": "manager123"})
        assert s == 200
        s, d = req("POST", "/api/password-reset/confirm",
                   {"token": reset_token, "new_password": "weak"})
        assert s == 422, (s, d)
        s, d = req("POST", "/api/password-reset/confirm",
                   {"token": reset_token, "new_password": "NewManager!2027"})
        assert s == 200, (s, d)
        s, _ = req("GET", "/api/me", token=mgr["token"])
        assert s == 401, s  # prior session revoked
        s, d = req("POST", "/api/password-reset/confirm",
                   {"token": reset_token, "new_password": "OtherPass!2027"})
        assert s == 400, (s, d)  # one-time only
        s, _ = req("POST", "/api/login", {"email": "manager@agentra.local", "password": "manager123"})
        assert s == 401, s
        s, mgr = req("POST", "/api/login", {"email": "manager@agentra.local", "password": "NewManager!2027"})
        assert s == 200
        passed.append("reset one-time, weak rejected, sessions revoked, new password works")

        # expired token rejected
        req("POST", "/api/password-reset/request", {"email": "manager@agentra.local"})
        time.sleep(0.2)
        expired_token = [r for r in RECEIVED if r["path"] == "/reset"][-1]["body"]["token"]
        conn = sqlite3.connect(db)
        conn.execute("UPDATE password_reset_tokens SET expires_at='2000-01-01T00:00:00Z' WHERE used_at IS NULL")
        conn.commit(); conn.close()
        s, d = req("POST", "/api/password-reset/confirm",
                   {"token": expired_token, "new_password": "AnotherPass!2027"})
        assert s == 400, (s, d)
        passed.append("expired reset token rejected")

        # --- MFA enrolment, challenge login, replay, recovery code ---
        s, owner = req("POST", "/api/login", {"email": "owner@agentra.local", "password": "owner123"})
        assert s == 200
        otok = owner["token"]
        s, d = req("POST", "/api/security/mfa/setup", {"password": "wrong"}, otok)
        assert s == 401, (s, d)
        s, setup = req("POST", "/api/security/mfa/setup", {"password": "owner123"}, otok)
        assert s == 200 and setup["secret"] and "otpauth://totp/" in setup["otpauth_uri"], setup
        conn = sqlite3.connect(db)
        pending = conn.execute("SELECT mfa_pending_secret_enc FROM users WHERE email='owner@agentra.local'").fetchone()[0]
        conn.close()
        assert setup["secret"] not in pending
        s, d = req("POST", "/api/security/mfa/confirm", {"code": "000000"}, otok)
        assert s == 401, (s, d)
        code = totp(setup["secret"])
        s, confirm = req("POST", "/api/security/mfa/confirm", {"code": code}, otok)
        assert s == 200 and len(confirm["recovery_codes"]) == 10, confirm
        conn = sqlite3.connect(db)
        hashes = [r[0] for r in conn.execute("SELECT code_hash FROM mfa_recovery_codes")]
        conn.close()
        assert all(c.replace("-", "") not in hashes for c in confirm["recovery_codes"])
        assert all(len(h) == 64 for h in hashes)
        passed.append("mfa setup encrypted, confirm issues hashed recovery codes once")

        # password alone now yields a challenge, not a session
        s, challenge = req("POST", "/api/login", {"email": "owner@agentra.local", "password": "owner123"})
        assert s == 200 and challenge["mfa_required"] and "token" not in challenge, challenge
        # replay of the enrolment code is rejected (counter already consumed)
        s, d = req("POST", "/api/login/mfa",
                   {"challenge_token": challenge["challenge_token"], "code": code})
        assert s == 401, (s, d)
        # recovery code works once
        recovery = confirm["recovery_codes"][0]
        s, owner2 = req("POST", "/api/login/mfa",
                        {"challenge_token": challenge["challenge_token"], "code": recovery})
        assert s == 200 and owner2["token"], owner2
        s, challenge2 = req("POST", "/api/login", {"email": "owner@agentra.local", "password": "owner123"})
        s, d = req("POST", "/api/login/mfa",
                   {"challenge_token": challenge2["challenge_token"], "code": recovery})
        assert s == 401, (s, d)  # recovery code consumed
        # fresh TOTP (next step) works
        s, owner3 = req("POST", "/api/login/mfa",
                        {"challenge_token": challenge2["challenge_token"],
                         "code": totp(setup["secret"], offset=1)})
        assert s == 200 and owner3["token"], owner3
        passed.append("mfa challenge login, totp replay blocked, recovery one-time")

        # --- session policy: max per user, list, revoke others, idle expiry ---
        s, sess = req("GET", "/api/security/sessions", token=owner3["token"])
        assert s == 200 and len(sess["sessions"]) <= 2, sess  # max=2 enforced
        assert any(x["current"] for x in sess["sessions"])
        s, d = req("POST", "/api/security/sessions/revoke", {"others": True}, owner3["token"])
        assert s == 200
        s, sess = req("GET", "/api/security/sessions", token=owner3["token"])
        assert len(sess["sessions"]) == 1 and sess["sessions"][0]["current"], sess
        # idle-expired session rejected
        conn = sqlite3.connect(db)
        conn.execute("UPDATE sessions SET last_seen_at='2000-01-01T00:00:00Z'")
        conn.commit(); conn.close()
        s, _ = req("GET", "/api/me", token=owner3["token"])
        assert s == 401, s
        passed.append("session max/list/revoke-others/idle expiry enforced")

        # disable MFA with password + recovery code, then plain login works
        s, challenge3 = req("POST", "/api/login", {"email": "owner@agentra.local", "password": "owner123"})
        s, owner4 = req("POST", "/api/login/mfa",
                        {"challenge_token": challenge3["challenge_token"],
                         "code": confirm["recovery_codes"][1]})
        assert s == 200, owner4
        s, d = req("POST", "/api/security/mfa/disable",
                   {"password": "owner123", "code": confirm["recovery_codes"][2]}, owner4["token"])
        assert s == 200, (s, d)
        s, plain = req("POST", "/api/login", {"email": "owner@agentra.local", "password": "owner123"})
        assert s == 200 and plain["token"], plain
        passed.append("mfa disable requires password+code, plain login restored")

        # --- alert webhook: signed, on delivery failure path ---
        # Point reset delivery at a dead port via a second instance is heavy;
        # instead verify alert signing unit-wise through the same helper the
        # server uses, and metrics counters moved.
        s, m = req("GET", "/api/metrics", token=METRICS_TOKEN)
        assert m["password_reset_requested"] >= 3 and m["password_reset_completed"] == 1, m
        assert m["login_success"] >= 3 and m["mfa_failure"] >= 2, m
        passed.append("metrics counters track auth/reset events")

        print(f"PASS {len(passed)}/{len(passed)}")
        for item in passed:
            print(" -", item)
    finally:
        proc.terminate()
        hook.shutdown()
        try:
            os.unlink(db)
        except OSError:
            pass


if __name__ == "__main__":
    main()
