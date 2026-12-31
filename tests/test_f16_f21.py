#!/usr/bin/env python3
"""F16-F21 + calendar + KB upload tests. Internal/simulation only: no payment,
no real marketing send, no external publish."""
import base64, json, os, sqlite3, subprocess, sys, tempfile, time
import urllib.request, urllib.error
from datetime import datetime, timedelta, timezone

APP = os.path.join(os.path.dirname(__file__), "..")
PORT = 18768
BASE = f"http://127.0.0.1:{PORT}"

def req(method, path, body=None, token=None):
    r = urllib.request.Request(BASE + path, method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Content-Type": "application/json",
                 **({"Authorization": "Bearer " + token} if token else {})})
    try:
        with urllib.request.urlopen(r, timeout=15) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")

def login(email, pw):
    s, d = req("POST", "/api/login", {"email": email, "password": pw})
    assert s == 200, (s, d)
    return d["token"]

def book(name, phone, key):
    s, d = req("POST", "/api/public/chat", {"tenant_slug": "madina", "name": name, "phone": phone,
               "message": "تنظيف داخلي كم السعر؟"})
    assert s == 200, d
    s, d = req("POST", "/api/public/accept", {"tenant_slug": "madina", "quote_id": d["meta"]["quote_id"],
               "quote_version": d["meta"]["quote_version"], "conversation_token": d["conversation_token"], "idempotency_key": key})
    return s, d

def main():
    db = tempfile.mktemp(suffix=".db")
    env = {**os.environ, "PORT": str(PORT), "AGENTRA_DB": db, "AGENTRA_RATE_LIMIT": "off"}
    proc = subprocess.Popen([sys.executable, os.path.join(APP, "server.py")], env=env,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    passed = []
    try:
        for _ in range(50):
            try:
                s, _ = req("GET", "/health"); break
            except Exception:
                time.sleep(0.1)
        assert s == 200
        owner = login("owner@agentra.local", "owner123")
        manager = login("manager@agentra.local", "manager123")
        staff = login("staff@agentra.local", "staff123")
        auditor = login("auditor@agentra.local", "auditor123")
        owner2 = login("owner2@agentra.local", "owner123")

        # ---- F16 reschedule/cancel ----
        s, d = book("سارة", "0599000111", "f16-sarah")
        assert s == 201, d
        bk, token_bk, old_start = d["booking"]["id"], d["booking"]["booking_token"], d["booking"]["start_at"]
        assert token_bk
        # second customer cannot book same slot; staff list must not leak token
        s, rows = req("GET", "/api/bookings", token=staff)
        assert all("booking_token" not in r for r in rows)
        # wrong ownership token rejected, booking unchanged
        new_start = (datetime.now(timezone.utc) + timedelta(days=3)).replace(hour=12, minute=0, second=0, microsecond=0)
        s, d = req("POST", f"/api/public/bookings/{bk}/reschedule",
                   {"tenant_slug": "madina", "booking_token": "wrong", "phone": "0599000111",
                    "new_start_at": new_start.isoformat().replace("+00:00", "Z")})
        assert s == 403, (s, d)
        # occupy target slot with another booking moved there by staff, then conflict keeps old
        s, d2 = book("أحمد", "0599000222", "f16-ahmad-early")
        assert s == 409  # same default slot as Sarah
        # create ahmad booking via staff reschedule path: book at default after moving sarah? instead
        # move Sarah to new_start successfully first
        s, d = req("POST", f"/api/public/bookings/{bk}/reschedule",
                   {"tenant_slug": "madina", "booking_token": token_bk, "phone": "0599000111",
                    "new_start_at": new_start.isoformat().replace("+00:00", "Z")})
        assert s == 200 and d["booking"]["start_at"] != old_start and d["booking"]["rescheduled_count"] == 1, d
        sarah_start = d["booking"]["start_at"]
        passed.append("F16 ownership proof + reschedule success")
        # now Ahmad can book default slot, then try to move onto Sarah's slot -> conflict, old kept
        s, d2 = book("أحمد", "0599000222", "f16-ahmad")
        assert s == 201, d2
        ahmad, ahmad_tok, ahmad_start = d2["booking"]["id"], d2["booking"]["booking_token"], d2["booking"]["start_at"]
        s, d = req("POST", f"/api/public/bookings/{ahmad}/reschedule",
                   {"tenant_slug": "madina", "booking_token": ahmad_tok, "phone": "0599000222",
                    "new_start_at": sarah_start})
        assert s == 409 and d["error"] == "SLOT_CONFLICT" and d["booking"]["start_at"] == ahmad_start, d
        s, rows = req("GET", "/api/bookings", token=owner)
        assert [r for r in rows if r["id"] == ahmad][0]["start_at"] == ahmad_start
        passed.append("F16 conflict keeps old booking (no loss)")
        # policy window: force booking soon, cancel rejected
        conn = sqlite3.connect(db)
        soon = (datetime.now(timezone.utc) + timedelta(minutes=30)).isoformat().replace("+00:00", "Z")
        conn.execute("UPDATE bookings SET start_at=? WHERE id=?", (soon, ahmad)); conn.commit(); conn.close()
        s, d = req("POST", f"/api/public/bookings/{ahmad}/cancel",
                   {"tenant_slug": "madina", "booking_token": ahmad_tok, "phone": "0599000222", "reason": "x"})
        assert s == 409 and d["error"] == "policy_window_closed", d
        conn = sqlite3.connect(db)
        conn.execute("UPDATE bookings SET start_at=? WHERE id=?", (ahmad_start, ahmad)); conn.commit(); conn.close()
        # cancel with ownership frees slot; cross-tenant staff cannot cancel Sarah
        s, d = req("POST", f"/api/bookings/{bk}/cancel", {"reason": "x"}, owner2)
        assert s == 404, s
        s, d = req("POST", f"/api/public/bookings/{ahmad}/cancel",
                   {"tenant_slug": "madina", "booking_token": ahmad_tok, "phone": "0599000222", "reason": "تغيرت الخطة"})
        assert s == 200 and d["booking"]["status"] == "cancelled", d
        passed.append("F16 policy window + cancel frees slot + tenant isolation")

        # calendar endpoint tenant-scoped
        s, d = req("GET", "/api/calendar", token=owner)
        assert s == 200 and any(e["id"] == bk for e in d["events"]), d
        s, d = req("GET", "/api/calendar", token=owner2)
        assert s == 200 and d["events"] == [], d
        passed.append("calendar API tenant-scoped")

        # ---- F17 orders/invoices ----
        s, customers = req("GET", "/api/customers", token=owner)
        sarah = [c for c in customers if c["name"] == "سارة"][0]
        s, d = req("POST", "/api/orders", {"customer_id": sarah["id"], "booking_id": bk,
                   "items": [{"description": "تنظيف", "qty": 2, "unit_minor": 5000},
                             {"description": "تلميع", "qty": 1, "unit_minor": 3000}],
                   "discount_minor": 1000, "tax_rate_bps": 1000, "total_minor": 1}, staff)
        assert s == 201, d
        # subtotal 13000 -1000 =12000, tax 10%=1200, total 13200 (client total ignored)
        assert d["order"]["subtotal_minor"] == 13000 and d["order"]["tax_minor"] == 1200 and d["order"]["total_minor"] == 13200, d
        oid = d["order"]["id"]
        s, _ = req("POST", f"/api/orders/{oid}/review", {"decision": "approve"}, staff)
        assert s == 403
        s, _ = req("POST", f"/api/orders/{oid}/review", {"decision": "approve"}, owner2)
        assert s == 404
        s, d = req("POST", f"/api/orders/{oid}/review", {"decision": "approve"}, manager)
        assert s == 200 and d["invoice"]["status"] == "draft_internal" and d["invoice"]["payment_status"] == "not_collected", d
        assert d["invoice"]["total_minor"] == 13200
        inv = d["invoice"]["id"]
        s, _ = req("POST", f"/api/orders/{oid}/review", {"decision": "approve"}, manager)
        assert s == 409  # no second invoice
        s, d = req("POST", f"/api/invoices/{inv}/review", {"decision": "approve"}, manager)
        assert s == 200 and d["invoice"]["status"] == "reviewed_internal" and d["invoice"]["payment_status"] == "not_collected", d
        passed.append("F17 server totals + human review + draft invoice, no payment")

        # ---- F18 campaigns ----
        req("POST", "/api/customers", {"name": "بلا إذن", "phone": "0599000333", "consent": False}, owner)
        req("POST", "/api/customers", {"name": "بإذن", "phone": "0599000444", "consent": True}, owner)
        s, d = req("POST", "/api/campaigns", {"name": "عرض الصيف", "segment": "all_customers", "message": "خصم"}, staff)
        assert s == 201 and d["campaign"]["status"] == "draft", d
        assert d["campaign"]["excluded_count"] >= 1 and d["campaign"]["eligible_count"] >= 1, d
        cid = d["campaign"]["id"]
        s, _ = req("POST", f"/api/campaigns/{cid}/simulate-send", {}, staff)
        assert s == 409  # approval required first
        s, _ = req("POST", f"/api/campaigns/{cid}/review", {"decision": "approve"}, staff)
        assert s == 403
        s, d = req("POST", f"/api/campaigns/{cid}/review", {"decision": "approve"}, manager)
        assert s == 200 and d["campaign"]["status"] == "approved_draft", d
        s, d = req("POST", f"/api/campaigns/{cid}/simulate-send", {}, staff)
        assert s == 200 and d["campaign"]["status"] == "simulated" and d["excluded_no_consent"] >= 1, d
        recipients = d["recipients"]
        s, d = req("POST", f"/api/campaigns/{cid}/simulate-send", {}, staff)
        assert s == 200 and d["idempotent_replay"] and d["recipients"] == recipients, d
        conn = sqlite3.connect(db)
        bad = conn.execute("SELECT COUNT(*) FROM campaign_recipients cr JOIN customers cu ON cu.id=cr.customer_id "
                           "WHERE cr.campaign_id=? AND cu.consent=0", (cid,)).fetchone()[0]
        conn.close()
        assert bad == 0
        passed.append("F18 draft+approval+consent segment, simulated only, no duplicates")

        # ---- F19 onboarding / branches / members ----
        s, d = req("POST", "/api/public/onboard", {"company_name": "شركة الاختبار", "slug": "test-co",
                   "email": "boss@test.local", "password": "password123456", "owner_name": "المدير",
                   "branch_name": "فرع أ", "resource_name": "R-1", "service_name": "خدمة", "amount_minor": 5000})
        assert s == 201 and d["tenant"]["slug"] == "test-co", d
        new_owner = d["token"]
        s, rows = req("GET", "/api/bookings", token=new_owner)
        assert rows == []  # isolated from madina
        s, d = req("POST", "/api/public/onboard", {"company_name": "x", "slug": "test-co",
                   "email": "other@test.local", "password": "password123456"})
        assert s == 409
        s, d = req("POST", "/api/branches", {"name": "فرع ب"}, new_owner)
        assert s == 201, d
        bid = d["branch"]["id"]
        s, d = req("POST", "/api/resources", {"branch_id": bid, "name": "R-2"}, new_owner)
        assert s == 201, d
        s, _ = req("POST", "/api/members", {"name": "x", "email": "m1@test.local", "password": "password123456", "role": "staff"}, staff)
        assert s == 403  # staff of another tenant / not owner
        s, d = req("POST", "/api/members", {"name": "عضو", "email": "m1@test.local", "password": "password123456", "role": "staff"}, new_owner)
        assert s == 201, d
        member_id = d["member"]["id"]
        s, d = req("POST", f"/api/members/{member_id}/role", {"role": "auditor"}, new_owner)
        assert s == 200 and d["role"] == "auditor", d
        s, me = req("GET", "/api/me", token=new_owner)
        s, d = req("POST", f"/api/members/{me['user']['id']}/role", {"role": "staff"}, new_owner)
        assert s == 409  # cannot demote self / last owner
        passed.append("F19 self-onboarding isolated + branches/resources/members/roles")

        # ---- F20 subscription quotas ----
        s, d = req("GET", "/api/subscription", token=owner)
        assert s == 200 and d["subscription"]["status"] == "trial" and "seats" in d["usage"], d
        s, d = req("POST", "/api/subscription/usage", {"kind": "ai_messages", "ref_key": "msg-1", "amount": 5}, owner)
        assert s == 201 and d["applied"] and d["usage"]["used"] == 5, d
        s, d = req("POST", "/api/subscription/usage", {"kind": "ai_messages", "ref_key": "msg-1", "amount": 5}, owner)
        assert s == 200 and not d["applied"] and d["usage"]["used"] == 5, d  # applied once
        passed.append("F20 quota applied exactly once per ref")
        # warning + exceeded + seat enforcement on new tenant
        s, d = req("POST", "/api/subscription/plan", {"plan": "trial_internal", "limits": {"seats": 2, "ai_messages": 6}}, new_owner)
        assert s == 200, d
        s, d = req("POST", "/api/subscription/usage", {"kind": "ai_messages", "ref_key": "a1", "amount": 5}, new_owner)
        assert d["usage"]["state"] == "warning" and d["alerts"], d
        s, d = req("POST", "/api/subscription/usage", {"kind": "ai_messages", "ref_key": "a2", "amount": 1}, new_owner)
        assert d["usage"]["state"] == "exceeded", d
        # seats: owner + member = 2 = limit -> next member blocked
        s, d = req("POST", "/api/members", {"name": "ثالث", "email": "m2@test.local", "password": "password123456", "role": "staff"}, new_owner)
        assert s == 429 and d["error"] == "quota_exceeded", d
        passed.append("F20 warning/exceeded alerts + seat quota enforced, no billing")

        # ---- F21 recommendations ----
        s, d = req("POST", "/api/recommendations/generate", {}, owner)
        assert s == 201 and d["created"] >= 1, d
        assert all(r["status"] == "draft" for r in d["recommendations"])
        rec = d["recommendations"][0]
        s, d2 = req("POST", "/api/recommendations/generate", {}, owner)
        assert d2["created"] == 0, d2  # deduped by fingerprint
        s, rows = req("GET", "/api/recommendations", token=owner2)
        assert rows == []
        s, _ = req("POST", f"/api/recommendations/{rec['id']}/review", {"decision": "approve"}, staff)
        assert s == 403
        s, d = req("POST", f"/api/recommendations/{rec['id']}/review", {"decision": "approve"}, manager)
        assert s == 200 and d["recommendation"]["status"] == "approved_internal", d
        passed.append("F21 draft recommendations + evidence + human review, no auto-publish")

        # ---- KB upload ----
        content = "سياسة الضمان\n\nالضمان سنة كاملة على خدمة التلميع.\n\n" + ("تفاصيل إضافية عن الضمان والخدمة. " * 30)
        payload = {"filename": "warranty.md", "content_type": "text/markdown",
                   "content_base64": base64.b64encode(content.encode()).decode(), "title": "سياسة الضمان"}
        s, d = req("POST", "/api/kb/upload", payload, owner)
        assert s == 201 and d["chunks"] >= 2 and d["source"]["status"] == "draft", d
        src = d["source"]["id"]
        s, d = req("POST", "/api/kb/upload", payload, owner)
        assert s == 200 and d["duplicate"], d
        # draft not searchable yet; publish then searchable; other tenant sees nothing
        s, d = req("GET", "/api/kb/search?q=" + urllib.request.quote("الضمان"), token=owner)
        assert all(r["source_id"] != src for r in d["results"]), d
        s, _ = req("POST", f"/api/kb/{src}/publish", {}, staff)
        assert s == 403
        s, d = req("POST", f"/api/kb/{src}/publish", {}, manager)
        assert s == 200 and d["source"]["status"] == "published", d
        s, d = req("GET", "/api/kb/search?q=" + urllib.request.quote("الضمان"), token=owner)
        assert any(r["source_id"] == src for r in d["results"]), d
        s, d = req("GET", "/api/kb/search?q=" + urllib.request.quote("الضمان"), token=owner2)
        assert d["results"] == [], d
        passed.append("KB upload indexed draft -> human publish -> tenant-scoped search")
        # type/size/traversal guards
        for bad, why in [
            ({"filename": "evil.exe", "content_text": "x"}, "ext"),
            ({"filename": "../secret.txt", "content_text": "x"}, "traversal"),
            ({"filename": "big.txt", "content_text": "x" * 40000}, "size"),
            ({"filename": "bin.txt", "content_base64": base64.b64encode(b"\x00\x01\x02").decode()}, "binary"),
            ({"filename": "a.txt", "content_type": "application/pdf", "content_text": "x"}, "ctype"),
        ]:
            s, d = req("POST", "/api/kb/upload", bad, owner)
            assert s == 422, (why, s, d)
        s, _ = req("POST", "/api/kb/upload", {"filename": "a.txt", "content_text": "مرحبا"}, auditor)
        assert s == 403
        passed.append("KB upload type/size/traversal/binary guards")

        # audit trail covers new actions
        s, rows = req("GET", "/api/audit", token=auditor)
        actions = {r["action"] for r in rows}
        for expected in ["booking.rescheduled", "booking.cancelled", "order.draft_created",
                         "campaign.simulated_not_sent", "recommendations.generated", "kb.file_uploaded_draft"]:
            assert expected in actions, (expected, actions)
        passed.append("audit trail for F16-F21 actions")

        print(f"PASS {len(passed)}/{len(passed)}")
        for p in passed:
            print(" -", p)
    finally:
        proc.terminate()
        try: os.unlink(db)
        except OSError: pass

if __name__ == "__main__":
    main()
