-- Epic 10 Group 4 (U4-2 & U4-3): Continuous-Score Optimization Arena Mode & Cohort Workspaces (SQLite)

ALTER TABLE workspaces
    ADD COLUMN workspace_mode TEXT NOT NULL DEFAULT 'standard'
    CHECK (workspace_mode IN ('standard', 'cohort', 'optimization'));

ALTER TABLE workspaces
    ADD COLUMN cohort_join_code TEXT;

CREATE UNIQUE INDEX IF NOT EXISTS idx_workspaces_cohort_join_code
    ON workspaces (cohort_join_code)
    WHERE cohort_join_code IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_workspaces_mode
    ON workspaces (workspace_mode, visibility);

ALTER TABLE nodes
    ADD COLUMN score_direction TEXT NOT NULL DEFAULT 'maximize'
    CHECK (score_direction IN ('maximize', 'minimize'));

ALTER TABLE nodes
    ADD COLUMN best_score REAL;

ALTER TABLE nodes
    ADD COLUMN best_artifact_id TEXT REFERENCES artifacts(id) ON DELETE SET NULL;
