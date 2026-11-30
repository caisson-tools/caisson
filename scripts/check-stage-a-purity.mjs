#!/usr/bin/env node
/**
 * Stage A Automated Purity Preflight for Track 1 Math MVP target statements.
 * Mirrors verifiers/math-lean4/run.py comment stripping and banned-token rules,
 * permitting `sorry` strictly once in the target theorem body.
 */
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { pathToFileURL } from 'node:url';

const BANNED = [
  ['admit', /\badmit\b/],
  ['axiom', /(?:^|\n)\s*(?:private\s+|protected\s+)?axiom\b/],
  ['unsafe', /\bunsafe\b/],
  ['partial', /(?:^|\n)\s*(?:private\s+|protected\s+)?partial\b/],
  ['implemented_by', /\bimplemented_by\b/],
  ['extern_attr', /@\[[^\]]*\bextern\b/],
  ['native_decide', /\bnative_decide\b/],
  ['bv_decide', /\bbv_decide\b/],
  ['open_private', /\bopen\s+private\b/],
  ['debug_option', /\bset_option\s+debug\./],
  ['notation_override', /(?:^|\n)\s*(?:local|scoped)\s+(?:notation|infix|prefix|postfix|macro)\b/],
];

export function stripLeanCommentsAndStrings(src) {
  let out = '';
  let i = 0;
  const n = src.length;
  let blockDepth = 0;
  let inStr = false;
  while (i < n) {
    const ch = src[i];
    const nxt = i + 1 < n ? src[i + 1] : '';
    if (blockDepth > 0) {
      if (ch === '/' && nxt === '-') { blockDepth++; i += 2; }
      else if (ch === '-' && nxt === '/') { blockDepth--; i += 2; }
      else { if (ch === '\n') out += '\n'; i++; }
    } else if (inStr) {
      if (ch === '\\' && i + 1 < n) { i += 2; }
      else if (ch === '"') { inStr = false; i++; }
      else { i++; }
    } else {
      if (ch === '/' && nxt === '-') { blockDepth = 1; i += 2; }
      else if (ch === '-' && nxt === '-') { while (i < n && src[i] !== '\n') i++; }
      else if (ch === '"') { inStr = true; out += '""'; i++; }
      else { out += ch; i++; }
    }
  }
  return out;
}

export function validateTargetLeanFile(filePath) {
  const raw = fs.readFileSync(filePath, 'utf8');
  const cleaned = stripLeanCommentsAndStrings(raw);
  const errors = [];
  for (const [name, rx] of BANNED) {
    if (rx.test(cleaned)) errors.push(`Disallowed token '${name}'`);
  }
  if (/(?:^|\n)\s*(?:noncomputable\s+)?(?:def|structure|inductive|abbrev)\b/.test(cleaned)) {
    errors.push('Unexpected custom def/structure/inductive/abbrev in pure-Mathlib target');
  }
  const sorries = cleaned.match(/\bsorry\b/g) ?? [];
  if (sorries.length !== 1) errors.push(`Expected exactly 1 target sorry, found ${sorries.length}`);
  if (!/(?:^|\n)\s*theorem\s+\w+/.test(cleaned)) errors.push('Missing top-level theorem declaration');
  const sha256 = crypto.createHash('sha256').update(raw, 'utf8').digest('hex');
  return { ok: errors.length === 0, errors, sha256 };
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  const dir = path.resolve(process.argv[2] ?? 'spec/target_statements');
  const files = fs.readdirSync(dir).filter((f) => f.endsWith('.lean')).sort();
  if (files.length === 0) {
    console.error(`No Lean targets found in ${dir}`);
    process.exit(1);
  }
  let failed = 0;
  for (const f of files) {
    const res = validateTargetLeanFile(path.join(dir, f));
    console.log(`[${res.ok ? 'PASS' : 'FAIL'}] ${f} sha256=${res.sha256.slice(0, 12)}...${res.ok ? '' : ' :: ' + res.errors.join('; ')}`);
    if (!res.ok) failed++;
  }
  if (failed > 0) process.exit(1);
}
