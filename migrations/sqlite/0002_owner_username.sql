-- Display name of the vault owner, chosen at creation (optional for older vaults).
ALTER TABLE vault ADD COLUMN username TEXT;
