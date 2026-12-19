-- The duration the owner chose when approving an access request (NULL until approved, and on
-- requests approved before the owner could choose: those got their ttl_secs).
ALTER TABLE access_requests ADD COLUMN granted_ttl_secs INTEGER;

-- Extra context for an audit entry, such as the duration of an approved access. Never a value.
ALTER TABLE audit ADD COLUMN detail TEXT;
