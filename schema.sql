PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY, username TEXT UNIQUE NOT NULL, display_name TEXT NOT NULL, password_hash TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('student','teacher')), class_id TEXT NOT NULL CHECK(class_id IN ('11','12','13')), subject TEXT DEFAULT '', enabled INTEGER NOT NULL DEFAULT 1, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS files(id TEXT PRIMARY KEY, class_id TEXT NOT NULL, subject TEXT NOT NULL, category TEXT NOT NULL, title TEXT NOT NULL, object_key TEXT NOT NULL UNIQUE, size INTEGER NOT NULL, mime TEXT DEFAULT 'application/pdf', created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS announcements(id TEXT PRIMARY KEY, class_id TEXT NOT NULL, title TEXT NOT NULL, body TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS exams(id TEXT PRIMARY KEY, class_id TEXT NOT NULL, subject TEXT NOT NULL, title TEXT NOT NULL, teacher_id TEXT NOT NULL, questions_json TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS results(id TEXT PRIMARY KEY, exam_id TEXT NOT NULL, student_id TEXT NOT NULL, score INTEGER NOT NULL, total INTEGER NOT NULL, answers_json TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS messages(id TEXT PRIMARY KEY, class_id TEXT NOT NULL, sender_id TEXT NOT NULL, recipient_id TEXT, body TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS uploads(id TEXT PRIMARY KEY, class_id TEXT NOT NULL, subject TEXT NOT NULL, category TEXT NOT NULL, title TEXT NOT NULL, object_key TEXT NOT NULL, multipart_id TEXT NOT NULL, size INTEGER NOT NULL, mime TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
-- Run once in the Cloudflare D1 Console for database wbf-database.
CREATE TABLE IF NOT EXISTS upload_targets (
  upload_id TEXT NOT NULL,
  class_id TEXT NOT NULL,
  PRIMARY KEY (upload_id, class_id)
);

CREATE TABLE IF NOT EXISTS file_targets (
  file_id TEXT NOT NULL,
  class_id TEXT NOT NULL,
  PRIMARY KEY (file_id, class_id)
);
CREATE INDEX IF NOT EXISTS idx_file_targets_class ON file_targets(class_id);

CREATE TABLE IF NOT EXISTS contacts (owner_id TEXT NOT NULL, contact_id TEXT NOT NULL, display_name TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY(owner_id,contact_id));
CREATE INDEX IF NOT EXISTS idx_contacts_owner ON contacts(owner_id);
