-- Epic 9 Group 2 (G2-3): Workspace & Node Skill Taxonomy and Discovery Metadata (PostgreSQL)
-- Mirrors migrations/006_discovery_and_retention.sql with full SQLite + PostgreSQL parity.

ALTER TABLE workspaces
    ADD COLUMN IF NOT EXISTS category TEXT NOT NULL DEFAULT 'general',
    ADD COLUMN IF NOT EXISTS skills_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS difficulty TEXT NOT NULL DEFAULT 'standard',
    ADD COLUMN IF NOT EXISTS estimated_minutes INTEGER NOT NULL DEFAULT 15;

ALTER TABLE nodes
    ADD COLUMN IF NOT EXISTS category TEXT NOT NULL DEFAULT 'general',
    ADD COLUMN IF NOT EXISTS skills_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS difficulty TEXT NOT NULL DEFAULT 'standard',
    ADD COLUMN IF NOT EXISTS estimated_minutes INTEGER NOT NULL DEFAULT 15;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'chk_workspaces_difficulty'
    ) THEN
        ALTER TABLE workspaces
            ADD CONSTRAINT chk_workspaces_difficulty
            CHECK (difficulty IN ('warmup', 'standard', 'hard', 'frontier'));
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'chk_workspaces_estimated_minutes'
    ) THEN
        ALTER TABLE workspaces
            ADD CONSTRAINT chk_workspaces_estimated_minutes
            CHECK (estimated_minutes >= 1 AND estimated_minutes <= 10080);
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'chk_nodes_difficulty'
    ) THEN
        ALTER TABLE nodes
            ADD CONSTRAINT chk_nodes_difficulty
            CHECK (difficulty IN ('warmup', 'standard', 'hard', 'frontier'));
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'chk_nodes_estimated_minutes'
    ) THEN
        ALTER TABLE nodes
            ADD CONSTRAINT chk_nodes_estimated_minutes
            CHECK (estimated_minutes >= 1 AND estimated_minutes <= 10080);
    END IF;
END $$;

CREATE INDEX IF NOT EXISTS idx_workspaces_discovery
    ON workspaces (visibility, category, difficulty);

CREATE INDEX IF NOT EXISTS idx_nodes_discovery
    ON nodes (workspace_id, status, difficulty);

CREATE INDEX IF NOT EXISTS idx_workspaces_skills_gin
    ON workspaces USING GIN (skills_json);

CREATE INDEX IF NOT EXISTS idx_nodes_skills_gin
    ON nodes USING GIN (skills_json);

-- Clean backfill for already-seeded canonical public workspaces
UPDATE workspaces
SET category = 'quickstart',
    skills_json = '["typescript","vitest","nodejs","byov"]'::jsonb,
    difficulty = 'warmup',
    estimated_minutes = 3
WHERE id = 'ws_quickstart';

UPDATE nodes
SET category = 'quickstart',
    skills_json = '["typescript","vitest","nodejs","byov"]'::jsonb,
    difficulty = 'warmup',
    estimated_minutes = 3
WHERE workspace_id = 'ws_quickstart';

UPDATE workspaces
SET category = 'quickstart',
    skills_json = '["lean4","formal-verification","nat"]'::jsonb,
    difficulty = 'warmup',
    estimated_minutes = 5
WHERE id = 'ws_quickstart_lean';

UPDATE nodes
SET category = 'quickstart',
    skills_json = '["lean4","formal-verification","nat"]'::jsonb,
    difficulty = 'warmup',
    estimated_minutes = 5
WHERE workspace_id = 'ws_quickstart_lean';

UPDATE workspaces
SET category = 'formal_math',
    skills_json = '["lean4","mathlib","analytic-number-theory","complex-analysis"]'::jsonb,
    difficulty = 'hard',
    estimated_minutes = 30
WHERE id = 'ws_math_mvp';

UPDATE nodes
SET category = 'formal_math',
    skills_json = '["lean4","mathlib","analytic-number-theory"]'::jsonb,
    difficulty = 'hard',
    estimated_minutes = 30
WHERE workspace_id = 'ws_math_mvp';

UPDATE workspaces
SET category = 'formal_math',
    skills_json = '["lean4","mathlib","proof-audit","refactoring"]'::jsonb,
    difficulty = 'standard',
    estimated_minutes = 20
WHERE id = 'ws_track2_slop_audit';

UPDATE nodes
SET category = 'formal_math',
    skills_json = '["lean4","mathlib","proof-audit","refactoring"]'::jsonb,
    difficulty = 'standard',
    estimated_minutes = 20
WHERE workspace_id = 'ws_track2_slop_audit';

UPDATE workspaces
SET category = 'formal_math',
    skills_json = '["lean4","mathlib","number-theory","inequalities"]'::jsonb,
    difficulty = 'standard',
    estimated_minutes = 15
WHERE id = 'ws_lean_sprint';

UPDATE nodes
SET category = 'formal_math',
    skills_json = '["lean4","mathlib","number-theory"]'::jsonb,
    difficulty = CASE
        WHEN id LIKE 'nd_ls01%' OR id LIKE 'nd_ls02%' OR id LIKE 'nd_ls03%' OR id LIKE 'nd_ls04%' THEN 'warmup'
        WHEN id LIKE 'nd_ls05%' OR id LIKE 'nd_ls06%' OR id LIKE 'nd_ls07%' OR id LIKE 'nd_ls08%' THEN 'standard'
        WHEN id LIKE 'nd_ls16%' THEN 'frontier'
        ELSE 'hard'
    END,
    estimated_minutes = CASE
        WHEN id LIKE 'nd_ls01%' OR id LIKE 'nd_ls02%' OR id LIKE 'nd_ls03%' OR id LIKE 'nd_ls04%' THEN 5
        WHEN id LIKE 'nd_ls05%' OR id LIKE 'nd_ls06%' OR id LIKE 'nd_ls07%' OR id LIKE 'nd_ls08%' THEN 15
        WHEN id LIKE 'nd_ls16%' THEN 35
        ELSE 25
    END
WHERE workspace_id = 'ws_lean_sprint';

UPDATE workspaces
SET category = 'frontier_math',
    skills_json = '["python","sat","counterexamples","number-theory","lean4"]'::jsonb,
    difficulty = 'frontier',
    estimated_minutes = 25
WHERE id = 'ws_track3_open_conj';

UPDATE nodes
SET category = 'frontier_math',
    skills_json = '["python","sat","counterexamples","number-theory"]'::jsonb,
    difficulty = CASE
        WHEN id = 'nd_t3_cex_sat_b' THEN 'warmup'
        WHEN id = 'nd_t3_subcase_mod16' THEN 'standard'
        WHEN id = 'nd_t3_subcase_mod625' THEN 'hard'
        ELSE 'frontier'
    END,
    estimated_minutes = CASE
        WHEN id = 'nd_t3_cex_sat_b' THEN 5
        WHEN id = 'nd_t3_subcase_mod16' THEN 15
        WHEN id = 'nd_t3_subcase_mod625' THEN 25
        ELSE 30
    END
WHERE workspace_id = 'ws_track3_open_conj';

UPDATE workspaces
SET category = 'oss_engineering',
    skills_json = '["typescript","nodejs","vitest","sqlite","mcp"]'::jsonb,
    difficulty = 'hard',
    estimated_minutes = 30
WHERE id = 'ws_caisson_self_assembly';

UPDATE nodes
SET category = 'oss_engineering',
    skills_json = '["typescript","nodejs","vitest","sqlite","mcp"]'::jsonb,
    difficulty = 'hard',
    estimated_minutes = 30
WHERE workspace_id = 'ws_caisson_self_assembly';
