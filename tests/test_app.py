#!/usr/bin/env python3
"""Automated tests: tenant isolation, permissions, approval binding/expiry,
duplicate booking idempotency, slot conflict, full Sarah journey."""
import json, os, subprocess, sys, tempfile, time, urllib.request, urllib.error

PORT = 18765
BASE = f"http://127.0.0.1:{PORT}"

def req(method, path, body=None, token=None):
    r = urllib.request.Request(BASE + path, method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Content-Type": "application/json", **({"Authorization": "Bearer " + token} if token else {})})
    try:
        with urllib.request.urlopen(r) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")

def login(email, pw):
    s, d = req("POST", "/api/login", {"email": email, "password": pw})
    assert s == 200, (s, d)
    return d["token"]

def main():
    db = tempfile.mktemp(suffix=".db")
    env = {**os.environ, "PORT": str(PORT), "AGENTRA_DB": db}
    proc = subprocess.Popen([sys.executable, os.path.join(os.path.dirname(__file__), "..", "server.py")],
                            env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    passed = []
    try:
        for _ in range(50):
            try:
                s, _ = req("GET", "/health"); break
            except Exception:
                time.sleep(0.1)
        assert s == 200; passed.append("health")

        owner = login("owner@agentra.local", "owner123")
        manager = login("manager@agentra.local", "manager123")
        staff = login("staff@agentra.local", "staff123")
        auditor = login("auditor@agentra.local", "auditor123")
        owner2 = login("owner2@agentra.local", "owner123")
        passed.append("login all roles")

        # Sarah journey: inquiry -> quote 100 -> discount request -> approval -> accept -> booking 90
        s, d = req("POST", "/api/public/chat", {"tenant_slug": "madina", "name": "سارة",
                   "message": "تنظيف داخلي لسيارة صغيرة بكرة بعد الظهر، كم السعر؟"})
        assert s == 200 and "100" in d["reply"], d
        conv, conv_token, quote_id, qver = d["conversation_id"], d["conversation_token"], d["meta"]["quote_id"], d["meta"]["quote_version"]
        s, d = req("POST", "/api/public/chat", {"tenant_slug": "madina", "conversation_id": conv, "conversation_token": conv_token,
                   "message": "الساعة تنتين، بتنزلها لـ90؟"})
        assert s == 200 and "غير محجوز" in d["reply"], d
        approval_id = d["meta"]["approval_id"]
        passed.append("sarah quote+discount request, no premature confirmation")

        # permission: staff and auditor cannot approve
        s, _ = req("POST", f"/api/approvals/{approval_id}/decision", {"decision": "approve"}, staff)
        assert s == 403, s
        s, _ = req("POST", "/api/customers", {"name": "x"}, auditor)
        assert s == 403, s
        passed.append("permission denial staff/auditor")

        # tenant isolation: tenant2 sees no approvals/conversations of tenant1, cannot decide
        s, rows = req("GET", "/api/approvals", token=owner2)
        assert s == 200 and rows == [], rows
        s, _ = req("POST", f"/api/approvals/{approval_id}/decision", {"decision": "approve"}, owner2)
        assert s == 404, s
        s, rows = req("GET", "/api/conversations", token=owner2)
        assert rows == [], rows
        passed.append("tenant isolation")

        # accept before approval must fail
        s, d = req("POST", "/api/public/accept", {"tenant_slug": "madina", "quote_id": quote_id,
                   "quote_version": qver, "conversation_token": conv_token, "idempotency_key": "early-1"})
        assert s == 409 and d["error"] == "approval_required", (s, d)
        passed.append("no booking before approval")

        # manager approves -> new quote version at 90
        s, d = req("POST", f"/api/approvals/{approval_id}/decision", {"decision": "approve"}, manager)
        assert s == 200 and d["total_minor"] == 9000, d
        new_q, new_v = d["quote_id"], d["quote_version"]
        # old version acceptance rejected
        s, d2 = req("POST", "/api/public/accept", {"tenant_slug": "madina", "quote_id": new_q,
                    "quote_version": qver, "conversation_token": conv_token, "idempotency_key": "stale-1"})
        assert s == 409, (s, d2)
        passed.append("approval bound to version")

        # explicit acceptance -> confirmed booking; duplicate replay idempotent
        s, d = req("POST", "/api/public/accept", {"tenant_slug": "madina", "quote_id": new_q,
                   "quote_version": new_v, "conversation_token": conv_token, "idempotency_key": "sarah-1"})
        assert s == 201 and d["booking"]["amount_minor"] == 9000 and d["booking"]["status"] == "confirmed", d
        bid = d["booking"]["id"]
        s, d = req("POST", "/api/public/accept", {"tenant_slug": "madina", "quote_id": new_q,
                   "quote_version": new_v, "conversation_token": conv_token, "idempotency_key": "sarah-1"})
        assert s == 200 and d["booking"]["id"] == bid and d["idempotent_replay"], d
        s, rows = req("GET", "/api/bookings", token=owner)
        assert len([r for r in rows if r["id"] == bid]) == 1
        passed.append("sarah booking confirmed + idempotent duplicate")

        # slot conflict: second customer same slot/resource
        s, d = req("POST", "/api/public/chat", {"tenant_slug": "madina", "name": "أحمد",
                   "message": "بدي حجز تنظيف داخلي كم السعر؟"})
        q2, v2, tok2 = d["meta"]["quote_id"], d["meta"]["quote_version"], d["conversation_token"]
        s, d = req("POST", "/api/public/accept", {"tenant_slug": "madina", "quote_id": q2,
                   "quote_version": v2, "conversation_token": tok2, "idempotency_key": "ahmad-1"})
        assert s == 409 and d["error"] == "SLOT_CONFLICT" and d["alternatives"], (s, d)
        passed.append("slot conflict prevented with alternatives")

        # expired approval: create then force-expire in DB, decision -> 410
        import sqlite3
        s, d = req("POST", "/api/public/chat", {"tenant_slug": "madina", "name": "منى",
                   "message": "تنظيف داخلي كم السعر؟"})
        conv3, tok3 = d["conversation_id"], d["conversation_token"]
        s, d = req("POST", "/api/public/chat", {"tenant_slug": "madina", "conversation_id": conv3, "conversation_token": tok3,
                   "message": "بتنزلها لـ80 خصم؟"})
        aid3 = d["meta"]["approval_id"]
        conn = sqlite3.connect(db)
        conn.execute("UPDATE approvals SET expires_at='2000-01-01T00:00:00Z' WHERE id=?", (aid3,)); conn.commit(); conn.close()
        s, d = req("POST", f"/api/approvals/{aid3}/decision", {"decision": "approve"}, manager)
        assert s == 410, (s, d)
        passed.append("expired approval rejected")

        # human takeover stops agent replies
        s, _ = req("POST", f"/api/conversations/{conv}/takeover", {}, staff)
        assert s == 200
        s, d = req("POST", "/api/public/chat", {"tenant_slug": "madina", "conversation_id": conv, "conversation_token": conv_token, "message": "مرحبا"})
        assert d["reply"] is None, d
        passed.append("human takeover pauses agent")

        # simulator writes nothing real
        s, before = req("GET", "/api/dashboard", token=owner)
        s, d = req("POST", "/api/agents/simulate", {"message": "كم سعر التنظيف؟"}, owner)
        assert s == 200 and "100" in d["reply"], d
        s, after = req("GET", "/api/dashboard", token=owner)
        assert before["qualified_requests"] == after["qualified_requests"]
        passed.append("simulator no real writes")

        # dashboard computed from data + audit exists
        assert after["confirmed_bookings"] == 1 and after["qualified_requests"] >= 1
        s, rows = req("GET", "/api/audit", token=auditor)
        assert s == 200 and any(r["action"] == "booking.confirmed" for r in rows)
        passed.append("dashboard from data + audit log")

        print(f"PASS {len(passed)}/{len(passed)}")
        for p in passed:
            print(" -", p)
    finally:
        proc.terminate()
        try: os.unlink(db)
        except OSError: pass

if __name__ == "__main__":
    main()
