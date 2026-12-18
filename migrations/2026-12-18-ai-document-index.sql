-- WBF AI document indexing
-- Safe, additive migration. Existing files and uploads are not modified.
CREATE TABLE IF NOT EXISTS ai_file_index (
  file_id TEXT PRIMARY KEY,
  status TEXT NOT NULL DEFAULT 'pending'
    CHECK(status IN ('pending','processing','ready','failed')),
  page_count INTEGER NOT NULL DEFAULT 0,
  chunk_count INTEGER NOT NULL DEFAULT 0,
  indexed_at TEXT,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  error_message TEXT
);

CREATE TABLE IF NOT EXISTS ai_file_chunks (
  id TEXT PRIMARY KEY,
  file_id TEXT NOT NULL,
  page_number INTEGER NOT NULL,
  chunk_index INTEGER NOT NULL,
  content TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE(file_id, page_number, chunk_index)
);

CREATE INDEX IF NOT EXISTS idx_ai_file_chunks_file
  ON ai_file_chunks(file_id);

CREATE INDEX IF NOT EXISTS idx_ai_file_chunks_lookup
  ON ai_file_chunks(file_id, page_number, chunk_index);

CREATE INDEX IF NOT EXISTS idx_ai_file_index_status
  ON ai_file_index(status, updated_at);
