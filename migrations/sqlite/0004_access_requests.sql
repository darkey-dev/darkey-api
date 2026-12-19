ALTER TABLE agent_projects ADD COLUMN expires_at INTEGER;

CREATE TABLE access_requests (
    id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    reason TEXT NOT NULL,
    ttl_secs INTEGER NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'denied', 'expired')),
    created_at INTEGER NOT NULL,
    decided_at INTEGER,
    expires_at INTEGER NOT NULL
);

CREATE INDEX access_requests_agent_status ON access_requests (agent_id, status);
CREATE INDEX access_requests_status ON access_requests (status, created_at);
