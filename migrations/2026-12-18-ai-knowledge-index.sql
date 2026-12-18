-- WBF AI knowledge index
-- Safe to run once; preserves all existing files and file metadata.

CREATE TABLE IF NOT EXISTS ai_file_index (
  file_id TEXT PRIMARY KEY,
  status TEXT NOT NULL DEFAULT 'pending'
    CHECK (status IN ('pending','processing','ready','failed','unsupported')),
  page_count INTEGER NOT NULL DEFAULT 0,
  chunk_count INTEGER NOT NULL DEFAULT 0,
  indexed_at TEXT,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  error_message TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_ai_file_index_status
  ON ai_file_index(status, updated_at);

CREATE TABLE IF NOT EXISTS ai_file_chunks (
  id TEXT PRIMARY KEY,
  file_id TEXT NOT NULL,
  page_number INTEGER NOT NULL,
  chunk_number INTEGER NOT NULL DEFAULT 0,
  content TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE(file_id, page_number, chunk_number)
);

CREATE INDEX IF NOT EXISTS idx_ai_file_chunks_file_page
  ON ai_file_chunks(file_id, page_number, chunk_number);

-- Existing PDFs are queued for indexing without changing or deleting them.
INSERT OR IGNORE INTO ai_file_index(file_id, status)
SELECT id, 'pending' FROM files WHERE mime = 'application/pdf';
