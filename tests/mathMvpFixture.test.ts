// tests/mathMvpFixture.test.ts
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { validateTargetLeanFile } from '../scripts/check-stage-a-purity.mjs';

const ROOT = process.cwd();

describe('Track 1 Math MVP Fixture (PrimeNumberTheoremAnd @ f55e8555)', () => {
  it('verifies environment-lock.json SHA-256 matches env/lean-toolchain and env/lake-manifest.json', () => {
    const toolchain = fs.readFileSync(path.join(ROOT, 'env/lean-toolchain'), 'utf8').trim();
    const manifest = fs.readFileSync(path.join(ROOT, 'env/lake-manifest.json'), 'utf8');
    const lock = JSON.parse(fs.readFileSync(path.join(ROOT, 'env/environment-lock.json'), 'utf8'));

    expect(toolchain).toBe('leanprover/lean4:v4.33.1');
    expect(lock.mathlib_rev).toBe('0df444a360eaa60ab8c11dca51a86af692955474');
    expect(crypto.createHash('sha256').update(manifest, 'utf8').digest('hex')).toBe(lock.lake_manifest_sha256);
    expect(crypto.createHash('sha256').update(`${toolchain}\n${manifest}`, 'utf8').digest('hex')).toBe(
      lock.environment_lock_hash,
    );
  });

  it('passes Stage A automated purity preflight and SHA-256 parity across all 10 targets & audit drafts', () => {
    const targetDir = path.join(ROOT, 'spec/target_statements');
    const draftDir = path.join(ROOT, 'spec/audit_drafts');
    const targets = fs.readdirSync(targetDir).filter((f) => f.endsWith('.lean')).sort();
    expect(targets.length).toBe(10);

    for (const file of targets) {
      const nodeId = file.replace(/\.lean$/, '');
      const check = validateTargetLeanFile(path.join(targetDir, file));
      expect(check.ok, `${file}: ${check.errors.join(', ')}`).toBe(true);

      const draftPath = path.join(draftDir, `${nodeId}.audit_receipt.json`);
      expect(fs.existsSync(draftPath)).toBe(true);
      const receipt = JSON.parse(fs.readFileSync(draftPath, 'utf8'));
      expect(receipt.target_sha256).toBe(check.sha256);
      expect(receipt.stage_a_automated_preflight.status).toBe('pass');
      expect(receipt.blind_auditors.length).toBe(2);
    }
  });
});
