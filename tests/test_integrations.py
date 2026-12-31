#!/usr/bin/env python3
"""Integration adapters against local mock HTTP servers only. No real keys,
no external sends, no real payment."""
import base64, hashlib, hmac, io, json, os, subprocess, sys, tempfile, threading, time, zipfile
import urllib.request, urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

APP = os.path.join(os.path.dirname(__file__), "..")
PORT, MOCK = 18771, 18772
BASE = f"http://127.0.0.1:{PORT}"
CALLS = []

class Mock(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
        CALLS.append((self.path, body, dict(self.headers)))
        if self.path.endswith("/chat/completions"):
            out = {"choices": [{"message": {"content": "نعمل من السبت إلى الخميس من 9 صباحاً حتى 6 مساءً."}}]}
        elif self.path.endswith("/messages"):
            out = {"messages": [{"id": "wamid.mock1"}]}
        elif self.path.endswith("/checkout/sessions"):
            out = {"id": "cs_mock1", "url": "http://127.0.0.1/pay/cs_mock1", "status": "open"}
        else:
            out = {}
        data = json.dumps(out).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)

def req(method, path, body=None, token=None, headers=None, raw=None):
    data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
    r = urllib.request.Request(BASE + path, method=method, data=data,
        headers={"Content-Type": "application/json",
                 **({"Authorization": "Bearer " + token} if token else {}), **(headers or {})})
    try:
        with urllib.request.urlopen(r) as resp:
            payload = resp.read()
            try: return resp.status, json.loads(payload or b"{}")
            except Exception: return resp.status, payload.decode()
    except urllib.error.HTTPError as e:
        payload = e.read()
        try: return e.code, json.loads(payload or b"{}")
        except Exception: return e.code, payload.decode()

def sign(secret, raw):
    return "sha256=" + hmac.new(secret.encode(), raw, hashlib.sha256).hexdigest()

def main():
    # no-key fallback: provider reports unconfigured and deterministic reply is used
    sys.path.insert(0, os.path.abspath(APP))
    saved = {k: os.environ.pop(k, None) for k in ("AGENTRA_AI_API_KEY", "OPENAI_API_KEY")}
    try:
        import integrations
        prov = integrations.OpenAICompatibleProvider(lambda *a: ("رد حتمي", {"escalate": True}))
        assert prov.configured is False
        reply, meta = prov.reply(None, {"id": 1}, 1, 1, "سؤال")
        assert reply == "رد حتمي" and meta["fallback"] is True
    finally:
        for k, v in saved.items():
            if v is not None: os.environ[k] = v
    mock = ThreadingHTTPServer(("127.0.0.1", MOCK), Mock)
    threading.Thread(target=mock.serve_forever, daemon=True).start()
    db = tempfile.mktemp(suffix=".db")
    env = {**os.environ, "PORT": str(PORT), "AGENTRA_DB": db,
           "AGENTRA_AI_PROVIDER": "openai-compatible", "AGENTRA_AI_API_KEY": "test-only",
           "AGENTRA_AI_MODEL": "mock-model", "AGENTRA_AI_BASE_URL": f"http://127.0.0.1:{MOCK}/v1",
           "WHATSAPP_ACCESS_TOKEN": "test-only", "WHATSAPP_PHONE_NUMBER_ID": "12345",
           "WHATSAPP_APP_SECRET": "wa-secret", "WHATSAPP_VERIFY_TOKEN": "verify-me",
           "WHATSAPP_TENANT_SLUG": "madina", "WHATSAPP_GRAPH_BASE_URL": f"http://127.0.0.1:{MOCK}/graph",
           "PAYMENT_API_KEY": "test-only", "PAYMENT_WEBHOOK_SECRET": "pay-secret",
           "PAYMENT_API_BASE_URL": f"http://127.0.0.1:{MOCK}/pay",
           "PAYMENT_SUCCESS_URL": "http://127.0.0.1/ok", "PAYMENT_CANCEL_URL": "http://127.0.0.1/no"}
    proc = subprocess.Popen([sys.executable, os.path.join(APP, "server.py")], env=env,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    passed = []
    try:
        for _ in range(60):
            try:
                s, _ = req("GET", "/health"); break
            except Exception: time.sleep(0.1)
        assert s == 200
        s, d = req("POST", "/api/login", {"email": "owner@agentra.local", "password": "owner123"})
        token = d["token"]
        s, d = req("GET", "/api/ai/status", token=token)
        assert d["provider"] == "openai-compatible" and d["configured"] and d["proposal_only"], d
        passed.append("openai-compatible configured via env, proposal only")

        # informational question grounded in KB -> model proposal
        s, d = req("POST", "/api/public/chat", {"tenant_slug": "madina", "name": "سارة",
                                                "message": "ما هي ساعات العمل عندكم؟"})
        assert s == 200 and "السبت" in d["reply"] and d["meta"]["provider"] == "openai-compatible", d
        assert any(c[0].endswith("/chat/completions") for c in CALLS)
        # actionable price -> deterministic trusted quote, model not used for execution
        before = len([c for c in CALLS if c[0].endswith("/chat/completions")])
        s, d = req("POST", "/api/public/chat", {"tenant_slug": "madina", "name": "سارة",
                                                "message": "بكم التنظيف الداخلي؟"})
        assert d["meta"].get("quote_id") and "100" in d["reply"], d
        assert len([c for c in CALLS if c[0].endswith("/chat/completions")]) == before
        passed.append("ai grounded proposal + deterministic execution separation")

        # WhatsApp verify + signature + idempotency + Graph send (mock)
        s, d = req("GET", "/api/whatsapp/webhook?hub.mode=subscribe&hub.verify_token=verify-me&hub.challenge=abc123")
        assert s == 200 and d == "abc123", (s, d)
        payload = {"entry": [{"changes": [{"value": {
            "contacts": [{"wa_id": "970599111222", "profile": {"name": "منى"}}],
            "messages": [{"id": "wamid.in1", "from": "970599111222",
                          "text": {"body": "بكم التنظيف الداخلي؟"}}]}}]}]}
        raw = json.dumps(payload).encode()
        s, d = req("POST", "/api/whatsapp/webhook", raw=raw, headers={"X-Hub-Signature-256": "sha256=bad"})
        assert s == 403, d
        s, d = req("POST", "/api/whatsapp/webhook", raw=raw,
                   headers={"X-Hub-Signature-256": sign("wa-secret", raw)})
        assert s == 200 and d["processed"] == 1, d
        assert any(c[0].endswith("/12345/messages") for c in CALLS)
        s, d = req("POST", "/api/whatsapp/webhook", raw=raw,
                   headers={"X-Hub-Signature-256": sign("wa-secret", raw)})
        assert d["duplicates"] == 1 and d["processed"] == 0, d
        passed.append("whatsapp cloud verify/signature/idempotent/graph-send mock")

        # Payment checkout + signed webhook, mismatch rejected, duplicate idempotent
        s, customers = req("GET", "/api/customers", token=token)
        cid = customers[0]["id"]
        s, d = req("POST", "/api/orders", {"customer_id": cid, "items": [
            {"description": "تنظيف", "qty": 1, "unit_minor": 9000}]}, token)
        oid = d["order"]["id"]
        s, d = req("POST", f"/api/orders/{oid}/review", {"decision": "approve"}, token)
        inv = d["invoice"]; assert inv["payment_status"] == "not_collected"
        s, d = req("POST", f"/api/invoices/{inv['id']}/checkout", {"idempotency_key": "pay-1"}, token)
        assert s == 201 and d["checkout_url"].endswith("cs_mock1"), d
        s, d = req("POST", f"/api/invoices/{inv['id']}/checkout", {"idempotency_key": "pay-1"}, token)
        assert d["idempotent_replay"] is True, d
        event = {"id": "evt_bad", "type": "payment.succeeded",
                 "data": {"amount_minor": 1, "currency": "ILS",
                          "metadata": {"tenant_id": inv["tenant_id"], "invoice_id": inv["id"]}}}
        raw = json.dumps(event).encode()
        s, d = req("POST", "/api/payments/webhook", raw=raw,
                   headers={"X-Agentra-Payment-Signature": sign("pay-secret", raw)})
        assert s == 409 and d["error"] == "amount_mismatch", d
        event = {"id": "evt_ok", "type": "payment.succeeded",
                 "data": {"amount_minor": inv["total_minor"], "currency": inv["currency"],
                          "metadata": {"tenant_id": inv["tenant_id"], "invoice_id": inv["id"]}}}
        raw = json.dumps(event).encode()
        s, d = req("POST", "/api/payments/webhook", raw=raw,
                   headers={"X-Agentra-Payment-Signature": "sha256=bad"})
        assert s == 403, d
        s, d = req("POST", "/api/payments/webhook", raw=raw,
                   headers={"X-Agentra-Payment-Signature": sign("pay-secret", raw)})
        assert s == 200 and d["status"] == "paid", d
        s, d = req("POST", "/api/payments/webhook", raw=raw,
                   headers={"X-Agentra-Payment-Signature": sign("pay-secret", raw)})
        assert d["duplicate"] is True, d
        s, invoices = req("GET", "/api/invoices", token=token)
        paid = [i for i in invoices if i["id"] == inv["id"]][0]
        assert paid["payment_status"] == "paid" and paid["status"] == "paid", paid
        passed.append("payment checkout + signed webhook + mismatch/duplicate guards")

        # DOCX + PDF knowledge extraction, publish, semantic search
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("word/document.xml",
                       '<?xml version="1.0"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
                       '<w:body><w:p><w:r><w:t>سياسة الاستبدال خلال سبعة أيام مع الفاتورة</w:t></w:r></w:p></w:body></w:document>')
        s, d = req("POST", "/api/kb/upload", {"filename": "policy.docx",
                   "content_type": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                   "content_base64": base64.b64encode(buf.getvalue()).decode()}, token)
        assert s == 201 and "الاستبدال" in d["source"]["content"], d
        s, d = req("POST", f"/api/kb/{d['source']['id']}/publish", {}, token)
        assert s == 200, d
        import zlib
        stream = zlib.compress(b"BT (Warranty covers manufacturing defects for one year) Tj ET")
        pdf = b"%PDF-1.4\n1 0 obj<</Length " + str(len(stream)).encode() + b"/Filter/FlateDecode>>stream\n" + stream + b"\nendstream endobj\n%%EOF"
        s, d = req("POST", "/api/kb/upload", {"filename": "warranty.pdf", "content_type": "application/pdf",
                   "content_base64": base64.b64encode(pdf).decode()}, token)
        assert s == 201 and "Warranty" in d["source"]["content"], d
        s, d = req("POST", f"/api/kb/{d['source']['id']}/publish", {}, token)
        assert s == 200, d
        s, d = req("GET", "/api/kb/search?q=" + urllib.request.quote("استبدال فاتورة"), token=token)
        assert d["results"] and "الاستبدال" in d["results"][0]["content"], d
        s, d = req("GET", "/api/kb/search?q=warranty%20defects", token=token)
        assert d["results"] and "Warranty" in d["results"][0]["content"], d
        passed.append("docx/pdf extraction + publish + hybrid semantic search")

        print(f"PASS {len(passed)}/{len(passed)}")
        for p in passed: print(" -", p)
    finally:
        proc.terminate(); mock.shutdown()
        try: os.unlink(db)
        except OSError: pass

if __name__ == "__main__":
    main()
