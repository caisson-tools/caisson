-- Epic 10 Group 4 (U4-2 & U4-3): Continuous-Score Optimization Arena Mode & Cohort Workspaces (PostgreSQL)
-- Mirrors migrations/009_cohorts_and_optimization.sql with full SQLite + PostgreSQL parity.

ALTER TABLE workspaces
    ADD COLUMN IF NOT EXISTS workspace_mode TEXT NOT NULL DEFAULT 'standard',
    ADD COLUMN IF NOT EXISTS cohort_join_code TEXT;

ALTER TABLE nodes
    ADD COLUMN IF NOT EXISTS score_direction TEXT NOT NULL DEFAULT 'maximize',
    ADD COLUMN IF NOT EXISTS best_score DOUBLE PRECISION,
    ADD COLUMN IF NOT EXISTS best_artifact_id TEXT REFERENCES artifacts(id) ON DELETE SET NULL;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'chk_workspaces_mode'
    ) THEN
        ALTER TABLE workspaces
            ADD CONSTRAINT chk_workspaces_mode
            CHECK (workspace_mode IN ('standard', 'cohort', 'optimization'));
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'chk_nodes_score_direction'
    ) THEN
        ALTER TABLE nodes
            ADD CONSTRAINT chk_nodes_score_direction
            CHECK (score_direction IN ('maximize', 'minimize'));
    END IF;
END $$;

CREATE UNIQUE INDEX IF NOT EXISTS idx_workspaces_cohort_join_code
    ON workspaces (cohort_join_code)
    WHERE cohort_join_code IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_workspaces_mode
    ON workspaces (workspace_mode, visibility);
