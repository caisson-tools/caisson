-- Epic 9 Group 2 (G2-3): Workspace & Node Skill Taxonomy and Discovery Metadata (SQLite)
-- Adds structured discovery columns (`category`, `skills_json`, `difficulty`, `estimated_minutes`)
-- to `workspaces` and `nodes` for filtered `/explore`, `/explore/tasks`, `/explore/api/discover.json`,
-- and MCP Resource `caisson://discover`.

ALTER TABLE workspaces ADD COLUMN category TEXT NOT NULL DEFAULT 'general';
ALTER TABLE workspaces ADD COLUMN skills_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE workspaces ADD COLUMN difficulty TEXT NOT NULL DEFAULT 'standard'
    CHECK (difficulty IN ('warmup', 'standard', 'hard', 'frontier'));
ALTER TABLE workspaces ADD COLUMN estimated_minutes INTEGER NOT NULL DEFAULT 15
    CHECK (estimated_minutes >= 1 AND estimated_minutes <= 10080);

ALTER TABLE nodes ADD COLUMN category TEXT NOT NULL DEFAULT 'general';
ALTER TABLE nodes ADD COLUMN skills_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE nodes ADD COLUMN difficulty TEXT NOT NULL DEFAULT 'standard'
    CHECK (difficulty IN ('warmup', 'standard', 'hard', 'frontier'));
ALTER TABLE nodes ADD COLUMN estimated_minutes INTEGER NOT NULL DEFAULT 15
    CHECK (estimated_minutes >= 1 AND estimated_minutes <= 10080);

CREATE INDEX IF NOT EXISTS idx_workspaces_discovery
    ON workspaces (visibility, category, difficulty);

CREATE INDEX IF NOT EXISTS idx_nodes_discovery
    ON nodes (workspace_id, status, difficulty);

-- Clean backfill for already-seeded canonical public workspaces (idempotent no-ops on fresh DBs)
UPDATE workspaces
SET category = 'quickstart',
    skills_json = '["typescript","vitest","nodejs","byov"]',
    difficulty = 'warmup',
    estimated_minutes = 3
WHERE id = 'ws_quickstart';

UPDATE nodes
SET category = 'quickstart',
    skills_json = '["typescript","vitest","nodejs","byov"]',
    difficulty = 'warmup',
    estimated_minutes = 3
WHERE workspace_id = 'ws_quickstart';

UPDATE workspaces
SET category = 'quickstart',
    skills_json = '["lean4","formal-verification","nat"]',
    difficulty = 'warmup',
    estimated_minutes = 5
WHERE id = 'ws_quickstart_lean';

UPDATE nodes
SET category = 'quickstart',
    skills_json = '["lean4","formal-verification","nat"]',
    difficulty = 'warmup',
    estimated_minutes = 5
WHERE workspace_id = 'ws_quickstart_lean';

UPDATE workspaces
SET category = 'formal_math',
    skills_json = '["lean4","mathlib","analytic-number-theory","complex-analysis"]',
    difficulty = 'hard',
    estimated_minutes = 30
WHERE id = 'ws_math_mvp';

UPDATE nodes
SET category = 'formal_math',
    skills_json = '["lean4","mathlib","analytic-number-theory"]',
    difficulty = 'hard',
    estimated_minutes = 30
WHERE workspace_id = 'ws_math_mvp';

UPDATE workspaces
SET category = 'formal_math',
    skills_json = '["lean4","mathlib","proof-audit","refactoring"]',
    difficulty = 'standard',
    estimated_minutes = 20
WHERE id = 'ws_track2_slop_audit';

UPDATE nodes
SET category = 'formal_math',
    skills_json = '["lean4","mathlib","proof-audit","refactoring"]',
    difficulty = 'standard',
    estimated_minutes = 20
WHERE workspace_id = 'ws_track2_slop_audit';

UPDATE workspaces
SET category = 'formal_math',
    skills_json = '["lean4","mathlib","number-theory","inequalities"]',
    difficulty = 'standard',
    estimated_minutes = 15
WHERE id = 'ws_lean_sprint';

UPDATE nodes
SET category = 'formal_math',
    skills_json = '["lean4","mathlib","number-theory"]',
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
    skills_json = '["python","sat","counterexamples","number-theory","lean4"]',
    difficulty = 'frontier',
    estimated_minutes = 25
WHERE id = 'ws_track3_open_conj';

UPDATE nodes
SET category = 'frontier_math',
    skills_json = '["python","sat","counterexamples","number-theory"]',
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
    skills_json = '["typescript","nodejs","vitest","sqlite","mcp"]',
    difficulty = 'hard',
    estimated_minutes = 30
WHERE id = 'ws_caisson_self_assembly';

UPDATE nodes
SET category = 'oss_engineering',
    skills_json = '["typescript","nodejs","vitest","sqlite","mcp"]',
    difficulty = 'hard',
    estimated_minutes = 30
WHERE workspace_id = 'ws_caisson_self_assembly';
