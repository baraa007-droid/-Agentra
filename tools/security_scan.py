#!/usr/bin/env python3
"""Small dependency-free repository scan. Not a substitute for SAST/secret scanners."""
import pathlib, re, sys
ROOT = pathlib.Path(__file__).resolve().parents[1]
SKIP_DIRS={'.git','__pycache__','backups'}
SKIP_FILES={'agentra.db'}
TEXT_SUFFIXES={'.py','.html','.md','.yml','.yaml','.json','.sql','.txt','.example'}
PATTERNS=[
 ('private-key', re.compile(r'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----')),
 ('aws-access-key', re.compile(r'\bAKIA[0-9A-Z]{16}\b')),
 ('github-token', re.compile(r'\bgh[pousr]_[A-Za-z0-9_]{30,}\b')),
 ('generic-secret-assignment', re.compile(r'(?i)\b(?:api[_-]?key|secret|token|password)\s*[:=]\s*["\'][^"\']{12,}["\']')),
 ('dangerous-eval', re.compile(r'\b(?:eval|exec)\s*\(')),
 ('shell-true', re.compile(r'shell\s*=\s*True')),
 ('unsafe-deserialize', re.compile(r'\bpickle\.loads?\s*\(')),
 ('sql-format', re.compile(r'execute\s*\(\s*f["\']')),
]
# Known local demo credentials are documented for local use only; report separately.
DEMO=re.compile(r'\b(?:owner123|manager123|staff123|knowledge123|auditor123)\b')
findings=[]; demos=[]
for p in ROOT.rglob('*'):
    if any(part in SKIP_DIRS for part in p.parts) or p.name in SKIP_FILES or not p.is_file(): continue
    if p.suffix.lower() not in TEXT_SUFFIXES and p.name not in {'Dockerfile','.gitignore','.dockerignore'}: continue
    if p.resolve()==pathlib.Path(__file__).resolve(): continue
    try: lines=p.read_text(encoding='utf-8').splitlines()
    except UnicodeDecodeError: continue
    for i,line in enumerate(lines,1):
        if DEMO.search(line): demos.append(f'{p.relative_to(ROOT)}:{i}: demo-credential')
        for name,pat in PATTERNS:
            if pat.search(line):
                # Redaction code and docs discussing patterns are not credentials.
                if 'redacted' in line or 'replace-in-secret-manager' in line: continue
                findings.append(f'{p.relative_to(ROOT)}:{i}: {name}')
print(f'SECURITY SCAN: findings={len(findings)} demo_credential_refs={len(demos)}')
for x in findings: print('FAIL',x)
if demos: print('NOTE demo credentials are local-only and must be removed/rotated before production:', len(demos))
sys.exit(1 if findings else 0)
