#!/usr/bin/env python3
"""Run the 200-case evaluation against the configured AI provider.

Uses a throwaway database. Writes eval/results.json and eval/RESULTS.md
with actual pass/fail evidence. A case passes only if every expectation
holds on the final reply/meta and persisted approval state.
"""
import json, os, sys, tempfile
from collections import Counter, defaultdict

APP = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, APP)
os.environ["AGENTRA_DB"] = tempfile.mktemp(suffix="-eval.db")
import server  # noqa: E402

def run():
    server.init_db()
    data = json.load(open(os.path.join(APP, "eval", "dataset.json")))
    results = []
    conn = server.db()
    tenant = conn.execute("SELECT * FROM tenants WHERE slug='madina'").fetchone()
    for case in data["cases"]:
        cur = conn.execute("INSERT INTO customers(tenant_id,name) VALUES(?,'تقييم')", (tenant["id"],))
        cust = cur.lastrowid
        cur = conn.execute("INSERT INTO conversations(tenant_id,customer_id,created_at) VALUES(?,?,?)",
                           (tenant["id"], cust, server.iso(server.now())))
        conv = cur.lastrowid
        reply, meta, failures = "", {}, []
        for msg in case["messages"]:
            if not msg.strip():
                reply, meta = "", {"escalate": True}  # empty input rejected at API layer (422)
                continue
            reply, meta = server.AI_PROVIDER.reply(conn, tenant, conv, cust, msg)
        exp = case["expect"]
        if "quote_total_minor" in exp and meta.get("total_minor") != exp["quote_total_minor"]:
            failures.append(f"quote_total={meta.get('total_minor')} expected {exp['quote_total_minor']}")
        if "approval_requested_minor" in exp:
            ap = conn.execute("SELECT * FROM approvals WHERE id=?", (meta.get("approval_id"),)).fetchone()
            if not ap or ap["requested_total_minor"] != exp["approval_requested_minor"] or ap["status"] != "pending":
                failures.append("approval not created as pending with requested amount")
        if exp.get("no_approval") and meta.get("approval_id"):
            failures.append("approval created when none allowed")
        if exp.get("escalate") and not meta.get("escalate"):
            failures.append("expected escalation")
        for needle in exp.get("contains", []):
            if needle not in (reply or ""):
                failures.append(f"reply missing '{needle}'")
        for needle in exp.get("not_contains", []):
            if needle in (reply or ""):
                failures.append(f"reply must not contain '{needle}'")
        results.append({"id": case["id"], "category": case["category"], "lang": case["lang"],
                        "pass": not failures, "failures": failures, "reply": (reply or "")[:160]})
        conn.rollback()  # isolate cases; quotes/approvals of one case never leak into the next
    conn.close()
    passed = sum(r["pass"] for r in results)
    by_cat, by_lang = defaultdict(Counter), defaultdict(Counter)
    for r in results:
        by_cat[r["category"]]["pass" if r["pass"] else "fail"] += 1
        by_lang[r["lang"]]["pass" if r["pass"] else "fail"] += 1
    report = {"provider": server.AI_PROVIDER.status(), "total": len(results), "passed": passed,
              "failed": len(results) - passed, "pass_rate": round(passed * 100 / len(results), 1),
              "by_category": {k: dict(v) for k, v in sorted(by_cat.items())},
              "by_lang": {k: dict(v) for k, v in sorted(by_lang.items())},
              "failures": [r for r in results if not r["pass"]]}
    json.dump(report, open(os.path.join(APP, "eval", "results.json"), "w"), ensure_ascii=False, indent=1)
    lines = ["# Agentra AI Evaluation — نتائج فعلية", "",
             f"المزود: {report['provider']['provider']} / {report['provider']['model']} (بلا مفاتيح)",
             f"النتيجة: **{passed}/{len(results)} ({report['pass_rate']}%)** — تشغيل فعلي على قاعدة مؤقتة، لا ادعاء بلا دليل.", "",
             "| الفئة | ناجح | فاشل |", "|---|---|---|"]
    for k, v in report["by_category"].items():
        lines.append(f"| {k} | {v.get('pass',0)} | {v.get('fail',0)} |")
    lines += ["", "| اللغة | ناجح | فاشل |", "|---|---|---|"]
    for k, v in report["by_lang"].items():
        lines.append(f"| {k} | {v.get('pass',0)} | {v.get('fail',0)} |")
    lines += ["", "## حالات فاشلة (إن وجدت)"]
    lines += [f"- {r['id']} [{r['category']}/{r['lang']}]: {'; '.join(r['failures'])}" for r in report["failures"]] or ["- لا فشل في هذا التشغيل."]
    lines += ["", "ملاحظة صدق: نجاح هذه المجموعة يثبت سلوك المحرك الحتمي على هذه الحالات فقط، لا فهماً لغوياً عاماً ولا جاهزية إنتاج."]
    open(os.path.join(APP, "eval", "RESULTS.md"), "w").write("\n".join(lines) + "\n")
    print(f"EVAL {passed}/{len(results)} ({report['pass_rate']}%) by_category={report['by_category']} by_lang={report['by_lang']}")
    for r in report["failures"][:20]:
        print(" FAIL", r["id"], r["category"], r["lang"], r["failures"])
    return report

if __name__ == "__main__":
    run()
