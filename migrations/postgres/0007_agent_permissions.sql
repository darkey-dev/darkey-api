-- Optional abilities granted to an agent when it is created, beyond using its secrets.
-- Known: 'keys.list' (list every project and the names of its secrets, never a value).
CREATE TABLE agent_permissions (
    agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    permission TEXT NOT NULL,
    PRIMARY KEY (agent_id, permission)
);
