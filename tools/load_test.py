#!/usr/bin/env python3
"""Local load test: spins a throwaway server+DB, hammers mixed endpoints,
reports throughput, p50/p95/p99 latency, and error rate. Local only."""
import json, os, statistics, subprocess, sys, tempfile, threading, time
import urllib.request, urllib.error

APP = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PORT = 18766
BASE = f"http://127.0.0.1:{PORT}"
REQUESTS = int(os.environ.get("LOAD_REQUESTS", "600"))
WORKERS = int(os.environ.get("LOAD_WORKERS", "12"))

def req(method, path, body=None, token=None):
    r = urllib.request.Request(BASE + path, method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Content-Type": "application/json", **({"Authorization": "Bearer " + token} if token else {})})
    start = time.perf_counter()
    try:
        with urllib.request.urlopen(r, timeout=10) as resp:
            resp.read(); return resp.status, (time.perf_counter() - start) * 1000
    except urllib.error.HTTPError as e:
        e.read(); return e.code, (time.perf_counter() - start) * 1000
    except Exception:
        return 0, (time.perf_counter() - start) * 1000

def main():
    db = tempfile.mktemp(suffix="-load.db")
    env = {**os.environ, "PORT": str(PORT), "AGENTRA_DB": db}
    proc = subprocess.Popen([sys.executable, os.path.join(APP, "server.py")], env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(100):
            try:
                if req("GET", "/health")[0] == 200: break
            except Exception: pass
            time.sleep(0.1)
        # login once (rate limit applies to login group separately)
        r = urllib.request.Request(BASE + "/api/login", method="POST",
            data=json.dumps({"email": "owner@agentra.local", "password": "owner123"}).encode(),
            headers={"Content-Type": "application/json"})
        token = json.loads(urllib.request.urlopen(r).read())["token"]
        latencies, errors = [], []
        lock = threading.Lock()
        jobs = []
        for i in range(REQUESTS):
            kind = i % 4
            if kind == 0: jobs.append(("GET", "/health", None, None))
            elif kind == 1: jobs.append(("GET", "/api/dashboard", None, token))
            elif kind == 2: jobs.append(("GET", "/api/conversations", None, token))
            else: jobs.append(("POST", "/api/agents/simulate", {"message": "كم سعر التنظيف؟"}, token))
        def worker(chunk):
            for method, path, body, tok in chunk:
                status, ms = req(method, path, body, tok)
                with lock:
                    latencies.append(ms)
                    if status >= 400 or status == 0: errors.append(status)
        chunks = [jobs[i::WORKERS] for i in range(WORKERS)]
        start = time.perf_counter()
        threads = [threading.Thread(target=worker, args=(c,)) for c in chunks]
        [t.start() for t in threads]; [t.join() for t in threads]
        elapsed = time.perf_counter() - start
        latencies.sort()
        def pct(p): return round(latencies[min(len(latencies) - 1, int(len(latencies) * p / 100))], 1)
        report = {"requests": REQUESTS, "workers": WORKERS, "elapsed_s": round(elapsed, 2),
                  "throughput_rps": round(REQUESTS / elapsed, 1),
                  "p50_ms": pct(50), "p95_ms": pct(95), "p99_ms": pct(99),
                  "mean_ms": round(statistics.mean(latencies), 1),
                  "errors": len(errors), "error_rate_pct": round(len(errors) * 100 / REQUESTS, 2),
                  "note": "local throwaway DB, mixed health/dashboard/conversations/simulate; login excluded"}
        json.dump(report, open(os.path.join(APP, "tools", "load_results.json"), "w"), indent=1)
        print("LOAD", json.dumps(report))
        return 0 if report["error_rate_pct"] < 1 else 1
    finally:
        proc.terminate()
        try: os.unlink(db)
        except OSError: pass

if __name__ == "__main__":
    sys.exit(main())
