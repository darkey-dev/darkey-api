-- An approved access request grants one secret of a project, for a limited time.
CREATE TABLE agent_secret_grants (
    agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    secret_name TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    PRIMARY KEY (agent_id, project_id, secret_name),
    -- Deleting the secret (or its project) removes the grant.
    FOREIGN KEY (project_id, secret_name) REFERENCES secrets(project_id, name) ON DELETE CASCADE
);

-- NULL on requests made before per-secret grants (they asked for a whole project).
ALTER TABLE access_requests ADD COLUMN secret_name TEXT;

-- A project-wide request still waiting would now grant a single secret nobody named: let it lapse.
UPDATE access_requests SET status = 'expired' WHERE status = 'pending' AND secret_name IS NULL;
