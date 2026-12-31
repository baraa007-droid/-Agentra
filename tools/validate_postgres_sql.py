#!/usr/bin/env python3
"""Text-level PostgreSQL migration validation (no PostgreSQL execution claim)."""
import pathlib, re, sys
root=pathlib.Path(__file__).resolve().parents[1]/'db/postgres'
files=sorted(root.glob('*.sql'))
assert files, 'no SQL files'
all_sql=''
for p in files:
    s=p.read_text(encoding='utf-8'); all_sql+=s+'\n'
    assert s.count('BEGIN;')==s.count('COMMIT;'), f'unbalanced transaction in {p.name}'
    assert 'DROP TABLE' not in s.upper(), f'destructive DROP in {p.name}'
    assert not re.search(r'(?i)password\s*=\s*[\'"]',s), f'embedded password in {p.name}'
required=['tenants','users','sessions','branches','resources','services','prices','agents','kb_sources','kb_chunks','customers','conversations','messages','opportunities','tickets','followups','quotes','approvals','bookings','wa_contacts','wa_events','orders','order_items','invoices','campaigns','campaign_recipients','subscriptions','usage_events','recommendations','audit_log']
missing=[t for t in required if not re.search(rf'CREATE TABLE {t}\b',all_sql)]
assert not missing, f'missing tables: {missing}'
for token in ['EXCLUDE USING gist','UNIQUE (tenant_id, idempotency_key)','UNIQUE (tenant_id, quote_id, quote_version)','FOREIGN KEY (tenant_id,','btree_gist']:
    assert token in all_sql, f'missing safeguard: {token}'
print(f'POSTGRES SQL TEXT VALIDATION: PASS files={len(files)} tables={len(required)} execution=NOT_RUN')
