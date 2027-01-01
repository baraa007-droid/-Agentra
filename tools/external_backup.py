#!/usr/bin/env python3
"""Encrypted off-site backup to S3-compatible storage (stdlib only).

The backup payload (SQLite snapshot by default, or any file via --file) is
encrypted client-side before upload: scrypt-derived keys, ChaCha20 stream
cipher, HMAC-SHA256 encrypt-then-MAC. The storage provider only ever sees
ciphertext. Upload/download use AWS Signature Version 4 against any
S3-compatible endpoint (path-style addressing).

Configuration comes from the environment / host secret manager only:
  AGENTRA_BACKUP_PASSPHRASE   passphrase for key derivation (or
  AGENTRA_BACKUP_KEY          base64-encoded 32-byte key)
  AGENTRA_BACKUP_S3_ENDPOINT  e.g. https://s3.eu-central-1.amazonaws.com
  AGENTRA_BACKUP_S3_BUCKET
  AGENTRA_BACKUP_S3_REGION    default us-east-1
  AGENTRA_BACKUP_S3_ACCESS_KEY / AGENTRA_BACKUP_S3_SECRET_KEY
  AGENTRA_BACKUP_S3_PREFIX    default agentra/

Usage:
  python3 tools/external_backup.py upload [--file PATH]
  python3 tools/external_backup.py download --key KEY --out PATH
  python3 tools/external_backup.py verify-local [--file PATH]

No real bucket has been configured or tested from this repository; the
S3 contract is verified against a local HTTP mock in the test suite.
"""
import argparse
import base64
import hashlib
import hmac
import os
import sqlite3
import struct
import sys
import tempfile
import urllib.request
from datetime import datetime, timezone
from urllib.parse import quote

APP = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MAGIC = b"AGENTRA-BACKUP-V1\n"
_SCRYPT = {"n": 2 ** 15, "r": 8, "p": 1, "maxmem": 64 * 1024 * 1024}


class BackupError(RuntimeError):
    pass


# ---------- ChaCha20 (RFC 8439) ----------
def _rotl(v, c):
    return ((v << c) | (v >> (32 - c))) & 0xFFFFFFFF


def _quarter(state, a, b, c, d):
    state[a] = (state[a] + state[b]) & 0xFFFFFFFF
    state[d] = _rotl(state[d] ^ state[a], 16)
    state[c] = (state[c] + state[d]) & 0xFFFFFFFF
    state[b] = _rotl(state[b] ^ state[c], 12)
    state[a] = (state[a] + state[b]) & 0xFFFFFFFF
    state[d] = _rotl(state[d] ^ state[a], 8)
    state[c] = (state[c] + state[d]) & 0xFFFFFFFF
    state[b] = _rotl(state[b] ^ state[c], 7)


def chacha20_block(key, counter, nonce):
    constants = b"expand 32-byte k"
    state = list(struct.unpack("<4I", constants) + struct.unpack("<8I", key)
                 + (counter,) + struct.unpack("<3I", nonce))
    work = state[:]
    for _ in range(10):
        _quarter(work, 0, 4, 8, 12); _quarter(work, 1, 5, 9, 13)
        _quarter(work, 2, 6, 10, 14); _quarter(work, 3, 7, 11, 15)
        _quarter(work, 0, 5, 10, 15); _quarter(work, 1, 6, 11, 12)
        _quarter(work, 2, 7, 8, 13); _quarter(work, 3, 4, 9, 14)
    return struct.pack("<16I", *[((w + s) & 0xFFFFFFFF) for w, s in zip(work, state)])


def chacha20_xor(key, nonce, data, counter=0):
    out = bytearray()
    for offset in range(0, len(data), 64):
        block = chacha20_block(key, counter, nonce)
        chunk = data[offset:offset + 64]
        out.extend(b ^ k for b, k in zip(chunk, block))
        counter += 1
    return bytes(out)


# ---------- envelope encryption ----------
def _derive_keys(env, salt):
    raw_key = env.get("AGENTRA_BACKUP_KEY", "").strip()
    if raw_key:
        try:
            master = base64.b64decode(raw_key, validate=True)
        except Exception as exc:
            raise BackupError("AGENTRA_BACKUP_KEY must be base64") from exc
        if len(master) != 32:
            raise BackupError("AGENTRA_BACKUP_KEY must decode to 32 bytes")
        material = hashlib.scrypt(master, salt=salt, dklen=64, **_SCRYPT)
    else:
        passphrase = env.get("AGENTRA_BACKUP_PASSPHRASE", "")
        if len(passphrase) < 16:
            raise BackupError(
                "set AGENTRA_BACKUP_PASSPHRASE (16+ chars) or AGENTRA_BACKUP_KEY "
                "in the host secret manager")
        material = hashlib.scrypt(passphrase.encode(), salt=salt, dklen=64, **_SCRYPT)
    return material[:32], material[32:]


def encrypt_backup(plaintext, env=None):
    env = os.environ if env is None else env
    salt, nonce = os.urandom(16), os.urandom(12)
    enc_key, mac_key = _derive_keys(env, salt)
    ciphertext = chacha20_xor(enc_key, nonce, plaintext)
    header = MAGIC + salt + nonce
    tag = hmac.new(mac_key, header + ciphertext, hashlib.sha256).digest()
    return header + tag + ciphertext


def decrypt_backup(blob, env=None):
    env = os.environ if env is None else env
    header_len = len(MAGIC) + 16 + 12
    if len(blob) < header_len + 32 or not blob.startswith(MAGIC):
        raise BackupError("not an Agentra encrypted backup")
    salt = blob[len(MAGIC):len(MAGIC) + 16]
    nonce = blob[len(MAGIC) + 16:header_len]
    tag = blob[header_len:header_len + 32]
    ciphertext = blob[header_len + 32:]
    enc_key, mac_key = _derive_keys(env, salt)
    expected = hmac.new(mac_key, blob[:header_len] + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected):
        raise BackupError("backup authentication failed (wrong key or tampered data)")
    return chacha20_xor(enc_key, nonce, ciphertext)


# ---------- S3-compatible client (SigV4, path style) ----------
class S3Config:
    def __init__(self, env=None):
        env = os.environ if env is None else env
        self.endpoint = env.get("AGENTRA_BACKUP_S3_ENDPOINT", "").strip().rstrip("/")
        self.bucket = env.get("AGENTRA_BACKUP_S3_BUCKET", "").strip()
        self.region = env.get("AGENTRA_BACKUP_S3_REGION", "us-east-1").strip() or "us-east-1"
        self.access_key = env.get("AGENTRA_BACKUP_S3_ACCESS_KEY", "").strip()
        self.secret_key = env.get("AGENTRA_BACKUP_S3_SECRET_KEY", "")
        self.prefix = env.get("AGENTRA_BACKUP_S3_PREFIX", "agentra/").strip()
        missing = [name for name, value in (
            ("AGENTRA_BACKUP_S3_ENDPOINT", self.endpoint),
            ("AGENTRA_BACKUP_S3_BUCKET", self.bucket),
            ("AGENTRA_BACKUP_S3_ACCESS_KEY", self.access_key),
            ("AGENTRA_BACKUP_S3_SECRET_KEY", self.secret_key)) if not value]
        if missing:
            raise BackupError("external backup is not configured; missing: " + ", ".join(missing))
        if not (self.endpoint.startswith("https://")
                or self.endpoint.startswith(("http://127.0.0.1", "http://localhost"))):
            raise BackupError("AGENTRA_BACKUP_S3_ENDPOINT must use https")


def _signing_key(secret, date, region):
    key = ("AWS4" + secret).encode()
    for part in (date, region, "s3", "aws4_request"):
        key = hmac.new(key, part.encode(), hashlib.sha256).digest()
    return key


def s3_request(config, method, key, body=b"", opener=None, now=None):
    """One signed PUT/GET. Returns response body bytes."""
    now = now or datetime.now(timezone.utc)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    date = now.strftime("%Y%m%d")
    path = "/" + quote(config.bucket, safe="") + "/" + quote(key, safe="/~")
    host = config.endpoint.split("://", 1)[1]
    payload_hash = hashlib.sha256(body).hexdigest()
    headers = {"host": host, "x-amz-content-sha256": payload_hash,
               "x-amz-date": amz_date}
    signed_headers = ";".join(sorted(headers))
    canonical_headers = "".join(f"{k}:{headers[k]}\n" for k in sorted(headers))
    canonical = "\n".join([method, path, "", canonical_headers, signed_headers, payload_hash])
    scope = f"{date}/{config.region}/s3/aws4_request"
    to_sign = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope,
                         hashlib.sha256(canonical.encode()).hexdigest()])
    signature = hmac.new(_signing_key(config.secret_key, date, config.region),
                         to_sign.encode(), hashlib.sha256).hexdigest()
    request = urllib.request.Request(
        config.endpoint + path, data=body if method == "PUT" else None, method=method)
    for name, value in headers.items():
        if name != "host":
            request.add_header(name, value)
    request.add_header(
        "Authorization",
        f"AWS4-HMAC-SHA256 Credential={config.access_key}/{scope}, "
        f"SignedHeaders={signed_headers}, Signature={signature}")
    open_fn = opener or urllib.request.urlopen
    with open_fn(request, timeout=60) as response:
        return response.read()


def sqlite_snapshot_bytes(db_path):
    fd, tmp = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    try:
        src = sqlite3.connect(db_path)
        dst = sqlite3.connect(tmp)
        with dst:
            src.backup(dst)
        src.close(); dst.close()
        with open(tmp, "rb") as fh:
            return fh.read()
    finally:
        os.unlink(tmp)


def upload_backup(env=None, file_path=None, opener=None):
    env = os.environ if env is None else env
    config = S3Config(env)
    if file_path:
        with open(file_path, "rb") as fh:
            plaintext = fh.read()
        label = os.path.basename(file_path)
    else:
        db_path = env.get("AGENTRA_DB", os.path.join(APP, "agentra.db"))
        plaintext = sqlite_snapshot_bytes(db_path)
        label = "agentra.db"
    blob = encrypt_backup(plaintext, env)
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    key = f"{config.prefix}{label}.{ts}.enc"
    s3_request(config, "PUT", key, blob, opener=opener)
    return {"key": key, "plaintext_bytes": len(plaintext),
            "ciphertext_bytes": len(blob),
            "plaintext_sha256": hashlib.sha256(plaintext).hexdigest()}


def download_backup(key, env=None, opener=None):
    env = os.environ if env is None else env
    config = S3Config(env)
    blob = s3_request(config, "GET", key, opener=opener)
    return decrypt_backup(blob, env)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["upload", "download", "verify-local"])
    parser.add_argument("--file")
    parser.add_argument("--key")
    parser.add_argument("--out")
    args = parser.parse_args(argv)
    try:
        if args.command == "upload":
            print(upload_backup(file_path=args.file))
        elif args.command == "download":
            if not args.key or not args.out:
                parser.error("download requires --key and --out")
            data = download_backup(args.key)
            with open(args.out, "wb") as fh:
                fh.write(data)
            print({"written": args.out, "bytes": len(data),
                   "sha256": hashlib.sha256(data).hexdigest()})
        else:
            plaintext = (open(args.file, "rb").read() if args.file else
                         sqlite_snapshot_bytes(os.environ.get(
                             "AGENTRA_DB", os.path.join(APP, "agentra.db"))))
            blob = encrypt_backup(plaintext)
            assert decrypt_backup(blob) == plaintext
            print({"roundtrip": "ok", "plaintext_bytes": len(plaintext),
                   "ciphertext_bytes": len(blob)})
        return 0
    except BackupError as exc:
        print(str(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
