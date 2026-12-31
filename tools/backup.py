#!/usr/bin/env python3
"""SQLite backup + restore verification for Agentra (local only).

Usage:
  python3 tools/backup.py backup   # writes backups/agentra-<ts>.db + .sha256
  python3 tools/backup.py verify   # backs up, restores to temp, checks integrity + row counts
"""
import hashlib, os, re, sqlite3, sys, tempfile
from datetime import datetime, timezone

APP = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB = os.environ.get("AGENTRA_DB", os.path.join(APP, "agentra.db"))
BACKUP_DIR = os.path.join(APP, "backups")

def backup(dest=None):
    os.makedirs(BACKUP_DIR, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    dest = dest or os.path.join(BACKUP_DIR, f"agentra-{ts}.db")
    src = sqlite3.connect(DB)
    dst = sqlite3.connect(dest)
    with dst:
        src.backup(dst)
    src.close(); dst.close()
    digest = hashlib.sha256(open(dest, "rb").read()).hexdigest()
    open(dest + ".sha256", "w").write(digest + "\n")
    return dest, digest

def counts(path):
    conn = sqlite3.connect(path)
    tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")]
    out = {t: conn.execute("SELECT COUNT(*) FROM " + t).fetchone()[0]
           for t in tables if re.fullmatch(r"[a-z_]+", t)}
    integrity = conn.execute("PRAGMA integrity_check").fetchone()[0]
    conn.close()
    return integrity, out

def verify():
    dest, digest = backup()
    restored = tempfile.mktemp(suffix="-restored.db")
    src = sqlite3.connect(dest); dst = sqlite3.connect(restored)
    with dst:
        src.backup(dst)
    src.close(); dst.close()
    integrity, restored_counts = counts(restored)
    _, live_counts = counts(DB)
    os.unlink(restored)
    ok = integrity == "ok" and restored_counts == live_counts
    print(f"BACKUP {dest} sha256={digest[:16]}… size={os.path.getsize(dest)}")
    print(f"RESTORE integrity={integrity} counts_match={restored_counts == live_counts} tables={len(restored_counts)}")
    print("counts:", restored_counts)
    print("PASS" if ok else "FAIL")
    return 0 if ok else 1

if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "verify"
    if cmd == "backup":
        dest, digest = backup(); print(dest, digest)
    else:
        sys.exit(verify())
