-- Agentra PostgreSQL reference schema for F01-F21.
-- Status: reviewed as text in this repository; NOT executed against PostgreSQL here.
-- Apply only after staging review, backup, and migration rehearsal.
BEGIN;
CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE EXTENSION IF NOT EXISTS btree_gist;
CREATE EXTENSION IF NOT EXISTS citext;

CREATE TABLE tenants (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  slug text NOT NULL UNIQUE CHECK (slug ~ '^[a-z0-9][a-z0-9-]{1,62}$'),
  name text NOT NULL CHECK (length(trim(name)) > 0),
  currency char(3) NOT NULL DEFAULT 'ILS',
  timezone text NOT NULL DEFAULT 'Asia/Gaza',
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE users (
  id bigint GENERATED ALWAYS AS IDENTITY,
  tenant_id bigint NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
  email citext,
  email_norm text NOT NULL,
  name text NOT NULL,
  role text NOT NULL CHECK (role IN ('owner','branch_manager','staff','knowledge_editor','auditor')),
  salt text NOT NULL,
  pw_hash text NOT NULL,
  pw_iterations integer NOT NULL DEFAULT 210000 CHECK (pw_iterations >= 100000),
  active boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (id),
  UNIQUE (tenant_id, id),
  UNIQUE (email_norm)
);
-- citext is optional in some managed offerings; if unavailable, drop email column
-- in a reviewed migration and keep email_norm as the login identifier.

CREATE TABLE sessions (
  token_hash text PRIMARY KEY,
  tenant_id bigint NOT NULL,
  user_id bigint NOT NULL,
  expires_at timestamptz NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX sessions_expiry_idx ON sessions(expires_at);

CREATE TABLE branches (
  id bigint GENERATED ALWAYS AS IDENTITY,
  tenant_id bigint NOT NULL REFERENCES tenants(id),
  name text NOT NULL,
  timezone text NOT NULL,
  PRIMARY KEY (id), UNIQUE (tenant_id, id)
);
CREATE TABLE resources (
  id bigint GENERATED ALWAYS AS IDENTITY,
  tenant_id bigint NOT NULL,
  branch_id bigint NOT NULL,
  name text NOT NULL,
  kind text NOT NULL DEFAULT 'generic',
  PRIMARY KEY (id), UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, branch_id) REFERENCES branches(tenant_id, id)
);
CREATE TABLE services (
  id bigint GENERATED ALWAYS AS IDENTITY,
  tenant_id bigint NOT NULL,
  branch_id bigint NOT NULL,
  name text NOT NULL,
  name_en text,
  duration_min integer NOT NULL CHECK (duration_min > 0),
  buffer_min integer NOT NULL DEFAULT 0 CHECK (buffer_min >= 0),
  active boolean NOT NULL DEFAULT true,
  PRIMARY KEY (id), UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, branch_id) REFERENCES branches(tenant_id, id)
);
CREATE TABLE prices (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  tenant_id bigint NOT NULL,
  service_id bigint NOT NULL,
  amount_minor bigint NOT NULL CHECK (amount_minor >= 0),
  currency char(3) NOT NULL,
  valid_from timestamptz NOT NULL,
  valid_to timestamptz,
  CHECK (valid_to IS NULL OR valid_to > valid_from),
  FOREIGN KEY (tenant_id, service_id) REFERENCES services(tenant_id, id),
  EXCLUDE USING gist (
    tenant_id WITH =, service_id WITH =,
    tstzrange(valid_from, COALESCE(valid_to, 'infinity'::timestamptz), '[)') WITH &&
  )
);

CREATE TABLE agents (
  id bigint GENERATED ALWAYS AS IDENTITY,
  tenant_id bigint NOT NULL REFERENCES tenants(id),
  name text NOT NULL, role text NOT NULL, language text NOT NULL DEFAULT 'ar',
  tools jsonb NOT NULL DEFAULT '[]'::jsonb,
  limits jsonb NOT NULL DEFAULT '{}'::jsonb,
  escalation text NOT NULL DEFAULT '',
  status text NOT NULL DEFAULT 'draft' CHECK (status IN ('draft','published','disabled')),
  version integer NOT NULL DEFAULT 1 CHECK (version > 0),
  PRIMARY KEY (id), UNIQUE (tenant_id, id)
);
CREATE TABLE kb_sources (
  id bigint GENERATED ALWAYS AS IDENTITY,
  tenant_id bigint NOT NULL REFERENCES tenants(id),
  title text NOT NULL, content text NOT NULL, scope text NOT NULL DEFAULT 'tenant',
  status text NOT NULL DEFAULT 'draft' CHECK (status IN ('draft','published','withdrawn')),
  version integer NOT NULL DEFAULT 1,
  source_filename text, content_hash text,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (id), UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, content_hash)
);
CREATE TABLE kb_chunks (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  tenant_id bigint NOT NULL, source_id bigint NOT NULL,
  chunk_index integer NOT NULL CHECK (chunk_index >= 0),
  content text NOT NULL, tokens text NOT NULL DEFAULT '',
  -- embedding vector(1536) belongs in optional 002_pgvector.sql after provider choice.
  UNIQUE (tenant_id, source_id, chunk_index),
  FOREIGN KEY (tenant_id, source_id) REFERENCES kb_sources(tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX kb_chunks_tenant_source_idx ON kb_chunks(tenant_id, source_id);

CREATE TABLE customers (
  id bigint GENERATED ALWAYS AS IDENTITY,
  tenant_id bigint NOT NULL REFERENCES tenants(id),
  name text NOT NULL, phone text,
  verified boolean NOT NULL DEFAULT false,
  consent boolean NOT NULL DEFAULT false,
  consent_at timestamptz,
  PRIMARY KEY (id), UNIQUE (tenant_id, id)
);
CREATE UNIQUE INDEX customers_tenant_phone_uidx
  ON customers(tenant_id, phone) WHERE phone IS NOT NULL AND phone <> '';

CREATE TABLE conversations (
  id bigint GENERATED ALWAYS AS IDENTITY,
  tenant_id bigint NOT NULL, customer_id bigint,
  channel text NOT NULL DEFAULT 'website' CHECK (channel IN ('website','whatsapp')),
  owner_type text NOT NULL DEFAULT 'agent' CHECK (owner_type IN ('agent','human')),
  owner_id bigint,
  status text NOT NULL DEFAULT 'open' CHECK (status IN ('open','closed','pending_verification')),
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (id), UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, customer_id) REFERENCES customers(tenant_id, id)
);
CREATE TABLE messages (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  tenant_id bigint NOT NULL, conversation_id bigint NOT NULL,
  sender text NOT NULL CHECK (sender IN ('customer','agent','staff','system')),
  body text NOT NULL CHECK (length(body) <= 8000),
  created_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, conversation_id) REFERENCES conversations(tenant_id, id)
);
CREATE INDEX messages_conversation_time_idx ON messages(tenant_id, conversation_id, created_at);

CREATE TABLE opportunities (
  id bigint GENERATED ALWAYS AS IDENTITY,
  tenant_id bigint NOT NULL, customer_id bigint NOT NULL,
  title text NOT NULL, stage text NOT NULL DEFAULT 'new', owner_id bigint,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (id), UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, customer_id) REFERENCES customers(tenant_id, id)
);
CREATE TABLE tickets (
  id bigint GENERATED ALWAYS AS IDENTITY,
  tenant_id bigint NOT NULL, customer_id bigint,
  subject text NOT NULL,
  status text NOT NULL DEFAULT 'open' CHECK (status IN ('open','pending','closed')),
  priority text NOT NULL DEFAULT 'normal' CHECK (priority IN ('low','normal','high','urgent')),
  owner_id bigint, created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (id), UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, customer_id) REFERENCES customers(tenant_id, id)
);
CREATE TABLE followups (
  id bigint GENERATED ALWAYS AS IDENTITY,
  tenant_id bigint NOT NULL, customer_id bigint,
  title text NOT NULL, due_at timestamptz NOT NULL,
  status text NOT NULL DEFAULT 'open' CHECK (status IN ('open','done','cancelled')),
  owner_id bigint,
  PRIMARY KEY (id), UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, customer_id) REFERENCES customers(tenant_id, id)
);

CREATE TABLE quotes (
  id bigint GENERATED ALWAYS AS IDENTITY,
  tenant_id bigint NOT NULL, conversation_id bigint, customer_id bigint,
  service_id bigint NOT NULL, resource_id bigint NOT NULL,
  version integer NOT NULL CHECK (version > 0),
  total_minor bigint NOT NULL CHECK (total_minor >= 0),
  currency char(3) NOT NULL,
  start_at timestamptz NOT NULL,
  duration_min integer NOT NULL CHECK (duration_min > 0),
  status text NOT NULL CHECK (status IN ('draft','awaiting_approval','approved','accepted','expired','rejected')),
  expires_at timestamptz NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (id), UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, conversation_id, version),
  FOREIGN KEY (tenant_id, conversation_id) REFERENCES conversations(tenant_id, id),
  FOREIGN KEY (tenant_id, customer_id) REFERENCES customers(tenant_id, id),
  FOREIGN KEY (tenant_id, service_id) REFERENCES services(tenant_id, id),
  FOREIGN KEY (tenant_id, resource_id) REFERENCES resources(tenant_id, id)
);
CREATE TABLE approvals (
  id bigint GENERATED ALWAYS AS IDENTITY,
  tenant_id bigint NOT NULL, quote_id bigint NOT NULL, quote_version integer NOT NULL,
  kind text NOT NULL DEFAULT 'discount',
  requested_total_minor bigint NOT NULL CHECK (requested_total_minor >= 0),
  status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','approved','rejected','expired')),
  expires_at timestamptz NOT NULL, decided_by bigint, reason text,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (id), UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, quote_id) REFERENCES quotes(tenant_id, id),
  FOREIGN KEY (tenant_id, decided_by) REFERENCES users(tenant_id, id),
  CHECK ((status = 'pending' AND decided_by IS NULL) OR status <> 'pending')
);
CREATE UNIQUE INDEX approvals_one_pending_per_quote_version
  ON approvals(tenant_id, quote_id, quote_version) WHERE status = 'pending';

CREATE TABLE bookings (
  id bigint GENERATED ALWAYS AS IDENTITY,
  tenant_id bigint NOT NULL, quote_id bigint NOT NULL, quote_version integer NOT NULL,
  customer_id bigint NOT NULL, resource_id bigint NOT NULL,
  start_at timestamptz NOT NULL, end_at timestamptz NOT NULL,
  occupied tstzrange GENERATED ALWAYS AS (tstzrange(start_at, end_at, '[)')) STORED,
  amount_minor bigint NOT NULL CHECK (amount_minor >= 0),
  currency char(3) NOT NULL,
  status text NOT NULL DEFAULT 'confirmed' CHECK (status IN ('confirmed','in_service','completed','cancelled','no_show')),
  payment_status text NOT NULL DEFAULT 'unpaid' CHECK (payment_status IN ('unpaid','paid','refunded','not_collected')),
  idempotency_key text NOT NULL,
  booking_token_hash text,
  version integer NOT NULL DEFAULT 1 CHECK (version > 0),
  cancel_reason text, rescheduled_count integer NOT NULL DEFAULT 0 CHECK (rescheduled_count >= 0),
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (id), UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, quote_id, quote_version),
  UNIQUE (tenant_id, idempotency_key),
  CHECK (end_at > start_at),
  FOREIGN KEY (tenant_id, quote_id) REFERENCES quotes(tenant_id, id),
  FOREIGN KEY (tenant_id, customer_id) REFERENCES customers(tenant_id, id),
  FOREIGN KEY (tenant_id, resource_id) REFERENCES resources(tenant_id, id),
  EXCLUDE USING gist (
    tenant_id WITH =, resource_id WITH =, occupied WITH &&
  ) WHERE (status IN ('confirmed','in_service'))
);
CREATE INDEX bookings_tenant_start_idx ON bookings(tenant_id, start_at);

-- F15 WhatsApp (simulator today; provider fields remain server-side only)
CREATE TABLE wa_contacts (
  id bigint GENERATED ALWAYS AS IDENTITY,
  tenant_id bigint NOT NULL, wa_id text NOT NULL, customer_id bigint,
  consent boolean NOT NULL DEFAULT false, last_inbound_at timestamptz,
  PRIMARY KEY (id), UNIQUE (tenant_id, id), UNIQUE (tenant_id, wa_id),
  FOREIGN KEY (tenant_id, customer_id) REFERENCES customers(tenant_id, id)
);
CREATE TABLE wa_events (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  tenant_id bigint NOT NULL, provider_event_id text NOT NULL,
  direction text NOT NULL CHECK (direction IN ('inbound','outbound')),
  wa_id text NOT NULL, body text NOT NULL DEFAULT '', status text NOT NULL,
  conversation_id bigint, created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, provider_event_id),
  FOREIGN KEY (tenant_id, conversation_id) REFERENCES conversations(tenant_id, id)
);

-- F17 orders/invoices (internal drafts until a payment provider is approved)
CREATE TABLE orders (
  id bigint GENERATED ALWAYS AS IDENTITY,
  tenant_id bigint NOT NULL, customer_id bigint, booking_id bigint,
  status text NOT NULL DEFAULT 'draft',
  subtotal_minor bigint NOT NULL CHECK (subtotal_minor >= 0),
  discount_minor bigint NOT NULL DEFAULT 0 CHECK (discount_minor >= 0),
  tax_minor bigint NOT NULL DEFAULT 0 CHECK (tax_minor >= 0),
  total_minor bigint NOT NULL CHECK (total_minor >= 0),
  currency char(3) NOT NULL DEFAULT 'ILS', reviewed_by bigint, review_reason text,
  created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (id), UNIQUE (tenant_id, id),
  CHECK (total_minor = subtotal_minor - discount_minor + tax_minor),
  FOREIGN KEY (tenant_id, customer_id) REFERENCES customers(tenant_id, id),
  FOREIGN KEY (tenant_id, booking_id) REFERENCES bookings(tenant_id, id)
);
CREATE TABLE order_items (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  tenant_id bigint NOT NULL, order_id bigint NOT NULL,
  description text NOT NULL, qty integer NOT NULL CHECK (qty > 0),
  unit_minor bigint NOT NULL CHECK (unit_minor >= 0),
  line_total_minor bigint NOT NULL CHECK (line_total_minor = qty * unit_minor),
  FOREIGN KEY (tenant_id, order_id) REFERENCES orders(tenant_id, id) ON DELETE CASCADE
);
CREATE TABLE invoices (
  id bigint GENERATED ALWAYS AS IDENTITY,
  tenant_id bigint NOT NULL, order_id bigint NOT NULL, customer_id bigint,
  number text NOT NULL, status text NOT NULL DEFAULT 'draft_internal',
  subtotal_minor bigint NOT NULL, discount_minor bigint NOT NULL DEFAULT 0,
  tax_minor bigint NOT NULL DEFAULT 0, total_minor bigint NOT NULL,
  currency char(3) NOT NULL DEFAULT 'ILS',
  payment_status text NOT NULL DEFAULT 'not_collected',
  reviewed_by bigint, created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (id), UNIQUE (tenant_id, id), UNIQUE (tenant_id, order_id), UNIQUE (tenant_id, number),
  CHECK (total_minor = subtotal_minor - discount_minor + tax_minor),
  FOREIGN KEY (tenant_id, order_id) REFERENCES orders(tenant_id, id),
  FOREIGN KEY (tenant_id, customer_id) REFERENCES customers(tenant_id, id)
);

-- F18 marketing (simulation only until consent/provider/legal review)
CREATE TABLE campaigns (
  id bigint GENERATED ALWAYS AS IDENTITY,
  tenant_id bigint NOT NULL REFERENCES tenants(id),
  name text NOT NULL, segment text NOT NULL, channel text NOT NULL DEFAULT 'website',
  message text NOT NULL, status text NOT NULL DEFAULT 'draft'
    CHECK (status IN ('draft','approved','simulated','cancelled')),
  eligible_count integer NOT NULL DEFAULT 0, excluded_count integer NOT NULL DEFAULT 0,
  reviewed_by bigint, review_reason text, simulated_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (id), UNIQUE (tenant_id, id)
);
CREATE TABLE campaign_recipients (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  tenant_id bigint NOT NULL, campaign_id bigint NOT NULL, customer_id bigint NOT NULL,
  status text NOT NULL DEFAULT 'simulated_not_sent', created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, campaign_id, customer_id),
  FOREIGN KEY (tenant_id, campaign_id) REFERENCES campaigns(tenant_id, id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, customer_id) REFERENCES customers(tenant_id, id)
);

-- F19/F20 tenancy, subscriptions, quotas (no collection yet)
CREATE TABLE subscriptions (
  id bigint GENERATED ALWAYS AS IDENTITY,
  tenant_id bigint NOT NULL UNIQUE REFERENCES tenants(id),
  plan text NOT NULL DEFAULT 'trial_internal', status text NOT NULL DEFAULT 'trial',
  limits_json jsonb NOT NULL DEFAULT '{}'::jsonb,
  period_start timestamptz, period_end timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (id), UNIQUE (tenant_id, id)
);
CREATE TABLE usage_events (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  tenant_id bigint NOT NULL REFERENCES tenants(id),
  kind text NOT NULL, ref_key text NOT NULL,
  amount integer NOT NULL DEFAULT 1 CHECK (amount > 0),
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, kind, ref_key)
);

-- F21 recommendations (drafts requiring human review)
CREATE TABLE recommendations (
  id bigint GENERATED ALWAYS AS IDENTITY,
  tenant_id bigint NOT NULL REFERENCES tenants(id),
  kind text NOT NULL, title text NOT NULL, detail text NOT NULL, evidence jsonb NOT NULL DEFAULT '{}'::jsonb,
  fingerprint text NOT NULL, status text NOT NULL DEFAULT 'draft'
    CHECK (status IN ('draft','approved','rejected','dismissed')),
  reviewed_by bigint, review_reason text,
  created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (id), UNIQUE (tenant_id, id), UNIQUE (tenant_id, fingerprint)
);

CREATE TABLE audit_log (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  tenant_id bigint NOT NULL REFERENCES tenants(id),
  actor text NOT NULL, action text NOT NULL, entity text NOT NULL, entity_id bigint,
  detail text NOT NULL DEFAULT '', created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX audit_tenant_time_idx ON audit_log(tenant_id, created_at DESC);

-- Optional defense in depth: enable RLS only with a tested app role and
-- SET LOCAL app.tenant_id per transaction. Do not enable blindly.
-- Example policy pattern is documented in docs/POSTGRES_MIGRATION.md.

COMMIT;
