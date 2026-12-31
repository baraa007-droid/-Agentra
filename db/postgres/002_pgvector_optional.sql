-- Optional: run only on PostgreSQL with pgvector installed and after embedding
-- provider/model/dimension are approved. Not executed in this repository check.
BEGIN;
CREATE EXTENSION IF NOT EXISTS vector;
ALTER TABLE kb_chunks ADD COLUMN IF NOT EXISTS embedding vector(1536);
CREATE INDEX IF NOT EXISTS kb_chunks_embedding_idx
  ON kb_chunks USING hnsw (embedding vector_cosine_ops);
COMMIT;
