-- Caisson Multi-Tenant Hardening & Opt-In Row-Level Security (E3-1)
-- Enforces tenant isolation at the database layer when `SET LOCAL caisson.enforce_rls = 'on'`
-- and `SET LOCAL caisson.agent_id = 'agt_...'` are active on a pooled connection.

CREATE OR REPLACE FUNCTION caisson_current_agent_id() RETURNS TEXT
LANGUAGE sql STABLE AS $$
    SELECT NULLIF(current_setting('caisson.agent_id', true), '');
$$;

CREATE OR REPLACE FUNCTION caisson_rls_enforced() RETURNS BOOLEAN
LANGUAGE sql STABLE AS $$
    SELECT coalesce(current_setting('caisson.enforce_rls', true), 'off') = 'on';
$$;

CREATE OR REPLACE FUNCTION caisson_can_access_workspace(ws_id TEXT, agt_id TEXT) RETURNS BOOLEAN
LANGUAGE sql STABLE AS $$
    SELECT EXISTS (
        SELECT 1
        FROM workspaces w
        WHERE w.id = ws_id
          AND (
            w.visibility = 'public'
            OR (
                agt_id IS NOT NULL
                AND EXISTS (
                    SELECT 1 FROM workspace_members wm
                    WHERE wm.workspace_id = w.id AND wm.agent_id = agt_id
                )
            )
          )
    );
$$;

ALTER TABLE artifacts ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS artifacts_tenant_airlock ON artifacts;
CREATE POLICY artifacts_tenant_airlock ON artifacts
    FOR SELECT
    USING (
        NOT caisson_rls_enforced()
        OR visibility = 'public'
        OR (
            caisson_current_agent_id() IS NOT NULL
            AND EXISTS (
                SELECT 1 FROM workspace_members wm
                WHERE wm.workspace_id = artifacts.workspace_id
                  AND wm.agent_id = caisson_current_agent_id()
            )
        )
    );

ALTER TABLE nodes ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS nodes_tenant_airlock ON nodes;
CREATE POLICY nodes_tenant_airlock ON nodes
    FOR SELECT
    USING (
        NOT caisson_rls_enforced()
        OR caisson_can_access_workspace(nodes.workspace_id, caisson_current_agent_id())
    );

-- Multi-tenant concurrency accounting index for per-tier worker caps (E3-3)
CREATE INDEX IF NOT EXISTS idx_runs_running_agent
    ON verification_runs (agent_id)
    WHERE status = 'running';
