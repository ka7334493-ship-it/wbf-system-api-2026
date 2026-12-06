-- WBF: توسعة المنظومة - 2026-12-06
-- آمن لإعادة التشغيل: يستخدم CREATE TABLE IF NOT EXISTS و INSERT OR IGNORE.
-- شغّل هذا الملف مرة واحدة من D1 Console على قاعدة wbf-database.

CREATE TABLE IF NOT EXISTS teacher_classes (
  teacher_id TEXT NOT NULL,
  class_id TEXT NOT NULL CHECK(class_id IN ('11','12','13')),
  created_at TEXT DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (teacher_id, class_id)
);

-- ربط المدرسين الحاليين بالفصل المسجل في حساباتهم حتى لا يفقدوا صلاحياتهم.
INSERT OR IGNORE INTO teacher_classes (teacher_id, class_id)
SELECT id, class_id FROM users WHERE role = 'teacher';

CREATE INDEX IF NOT EXISTS idx_teacher_classes_class
ON teacher_classes(class_id);

CREATE TABLE IF NOT EXISTS student_profiles (
  user_id TEXT PRIMARY KEY,
  phone TEXT DEFAULT '',
  age TEXT DEFAULT '',
  birthday TEXT DEFAULT '',
  preferred_subject TEXT DEFAULT '',
  future_track TEXT DEFAULT '',
  bio TEXT DEFAULT '',
  updated_at TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS exam_attempts (
  id TEXT PRIMARY KEY,
  exam_id TEXT NOT NULL,
  student_id TEXT NOT NULL,
  answers_json TEXT NOT NULL,
  score INTEGER NOT NULL,
  total INTEGER NOT NULL,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP,
  UNIQUE (exam_id, student_id)
);

CREATE INDEX IF NOT EXISTS idx_exam_attempts_student
ON exam_attempts(student_id);

CREATE TABLE IF NOT EXISTS user_blocks (
  blocker_id TEXT NOT NULL,
  blocked_id TEXT NOT NULL,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (blocker_id, blocked_id),
  CHECK (blocker_id <> blocked_id)
);

CREATE TABLE IF NOT EXISTS announcement_authors (
  announcement_id TEXT PRIMARY KEY,
  sender_id TEXT NOT NULL,
  sender_role TEXT NOT NULL,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS message_reads (
  message_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  read_at TEXT DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (message_id, user_id)
);

CREATE INDEX IF NOT EXISTS idx_messages_recipient
ON messages(recipient_id, created_at);

CREATE INDEX IF NOT EXISTS idx_messages_class
ON messages(class_id, created_at);
