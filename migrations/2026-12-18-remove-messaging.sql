-- WBF: إزالة نظام التواصل نهائيًا - 2026-12-18
-- هذا التغيير يحذف بيانات الرسائل وجهات الاتصال والحظر نهائيًا.
-- لا يؤثر على الإعلانات أو الإشعارات الخاصة بها أو الحسابات أو الامتحانات أو الملفات.

DROP TABLE IF EXISTS message_reads;
DROP TABLE IF EXISTS message_deletions;
DROP TABLE IF EXISTS user_blocks;
DROP TABLE IF EXISTS contacts;
DROP TABLE IF EXISTS messages;

DROP INDEX IF EXISTS idx_messages_recipient;
DROP INDEX IF EXISTS idx_messages_class;
DROP INDEX IF EXISTS idx_contacts_owner;
