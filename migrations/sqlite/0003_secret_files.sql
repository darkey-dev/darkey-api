ALTER TABLE secrets ADD COLUMN kind TEXT NOT NULL DEFAULT 'text' CHECK (kind IN ('text', 'file'));
ALTER TABLE secrets ADD COLUMN filename TEXT;
ALTER TABLE secrets ADD COLUMN size INTEGER;
