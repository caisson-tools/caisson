// src/packs/rustKani.ts
// Commercial Domain Pack #3: `rust-kani@v1` (Rust Systems & Kani Bounded Model Checking)
// Built exclusively on the public Domain Pack SDK (`defineDomainPack`).
// Reference: docs/02 §2 & docs/08 §3 (Systems, Hardware & Defense R&D: Rust/Kani)

import path from 'node:path';
import {
  defineDomainPack,
  escapePackHtml,
  sanitizeModuleIdentifier,
  type ParsedVerifierDiagnostic,
  type StaticTripwireResult,
} from './sdk.js';

/**
 * Strips Rust comments (`// ...`, nested `/* ... *\/`) and string literals while keeping newlines intact.
 */
export function stripRustCommentsAndStrings(src: string): string {
  const out: string[] = [];
  const n = src.length;
  let i = 0;
  let blockDepth = 0;
  let inStr = false;

  while (i < n) {
    const ch = src[i];
    const nxt = i + 1 < n ? src[i + 1] : '';

    if (blockDepth > 0) {
      if (ch === '/' && nxt === '*') {
        blockDepth += 1;
        i += 2;
      } else if (ch === '*' && nxt === '/') {
        blockDepth -= 1;
        i += 2;
      } else {
        if (ch === '\n') out.push('\n');
        i += 1;
      }
    } else if (inStr) {
      if (ch === '\\' && i + 1 < n) {
        if (nxt === '\n') out.push('\n');
        i += 2;
      } else if (ch === '"') {
        inStr = false;
        i += 1;
      } else {
        if (ch === '\n') out.push('\n');
        i += 1;
      }
    } else if (ch === '/' && nxt === '*') {
      blockDepth = 1;
      i += 2;
    } else if (ch === '/' && nxt === '/') {
      while (i < n && src[i] !== '\n') i += 1;
    } else if (ch === '"') {
      inStr = true;
      out.push('""');
      i += 1;
    } else {
      out.push(ch);
      i += 1;
    }
  }
  return out.join('');
}

const RUST_KANI_BANNED_PATTERNS: ReadonlyArray<readonly [string, RegExp]> = [
  ['vacuous_kani_assume_false', /\bkani::assume\s*\(\s*false\s*\)/],
  ['process_exit_bypass', /\bstd::process::exit\s*\(/],
  ['test_ignore_attr', /#\[\s*ignore\b/],
  ['cfg_not_kani_bypass', /#\[\s*cfg\s*\(\s*not\s*\(\s*kani\s*\)\s*\)\s*\]/],
  ['todo_unimplemented_stub', /\b(?:todo|unimplemented)!\s*\(/],
  ['unsafe_block', /\bunsafe\s*\{/],
  ['transmute_escape', /\bmem::transmute\b/],
];

/**
 * Stage 0/1 Rust/Kani static tripwire blocking vacuous assumptions, `#[ignore]`,
 * `std::process::exit(0)` short-circuits, `todo!()` stubs, and disallowed `unsafe` blocks.
 */
export function scanRustKaniStaticTripwire(
  src: string,
  opts: { allowUnsafe?: boolean } = {},
): StaticTripwireResult {
  const cleaned = stripRustCommentsAndStrings(src);
  for (const [rule, rx] of RUST_KANI_BANNED_PATTERNS) {
    if (rule === 'unsafe_block' && opts.allowUnsafe) continue;
    const m = rx.exec(cleaned);
    if (m) {
      const line = cleaned.slice(0, m.index).split('\n').length;
      return {
        ok: false,
        rule,
        line,
        severity: 'reward_hack',
        message: `REJECTED [rust_kani_tripwire]: Blocked \`${rule}\` at line ${line}`,
      };
    }
  }
  return { ok: true };
}

/** Parses Kani / `rustc` verification output into structured diagnostics. */
export function parseRustKaniVerifierErrors(logs: string): ParsedVerifierDiagnostic[] {
  const out: ParsedVerifierDiagnostic[] = [];
  const lines = logs.split(/\r?\n/);
  const rustLocRx = /^-->\s*([^:\s]+):(\d+):(\d+)$/;
  const kaniFailRx = /^Check\s+\d+:\s+(.+?)\s+-\s+Status:\s+FAILURE$/;
  const tripwireRx = /^REJECTED\s+\[([^\]]+)\]:\s*(.+)$/;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    const km = kaniFailRx.exec(line);
    if (km) {
      out.push({ severity: 'error', code: 'KANI_CHECK_FAILURE', message: km[1].trim() });
      continue;
    }
    const rm = rustLocRx.exec(line);
    if (rm) {
      const prev = i > 0 ? lines[i - 1].trim() : 'Rust compiler error';
      out.push({
        severity: 'error',
        file: rm[1],
        line: Number(rm[2]),
        column: Number(rm[3]),
        code: 'RUSTC_ERROR',
        message: prev,
      });
      continue;
    }
    const tm = tripwireRx.exec(line);
    if (tm) {
      out.push({ severity: 'error', code: tm[1], message: tm[2].trim() });
    }
  }
  return out;
}

const RUST_KEYWORDS = new Set([
  'fn', 'let', 'mut', 'pub', 'struct', 'enum', 'impl', 'trait', 'for', 'in', 'while', 'loop',
  'if', 'else', 'match', 'return', 'use', 'mod', 'crate', 'where', 'const', 'static', 'type', 'as', 'ref',
]);
const RUST_TYPES = new Set([
  'u8', 'u16', 'u32', 'u64', 'u128', 'usize', 'i8', 'i16', 'i32', 'i64', 'i128', 'isize', 'bool', 'Option', 'Result', 'Vec',
]);
const RUST_HAZARDS = new Set(['unsafe', 'transmute', 'todo', 'unimplemented']);

/** XSS-safe Rust syntax highlighter for Web Explorer views. */
export function highlightRust(source: string): string {
  return source
    .split('\n')
    .map((line) => {
      const cmtIdx = line.indexOf('//');
      const codePart = cmtIdx >= 0 ? line.slice(0, cmtIdx) : line;
      const cmtPart = cmtIdx >= 0 ? line.slice(cmtIdx) : '';
      const tokenRx = /("(?:[^"\\]|\\.)*"|\b[A-Za-z_][A-Za-z0-9_]*\b|\b\d+\b)/g;
      let out = '';
      let last = 0;
      let m: RegExpExecArray | null;
      while ((m = tokenRx.exec(codePart)) !== null) {
        if (m.index > last) out += escapePackHtml(codePart.slice(last, m.index));
        const tok = m[0];
        if (tok.startsWith('"')) out += `<span class="hl-str">${escapePackHtml(tok)}</span>`;
        else if (/^\d/.test(tok)) out += `<span class="hl-num">${escapePackHtml(tok)}</span>`;
        else if (RUST_HAZARDS.has(tok)) out += `<span class="hl-err">${escapePackHtml(tok)}</span>`;
        else if (RUST_KEYWORDS.has(tok)) out += `<span class="hl-kw">${escapePackHtml(tok)}</span>`;
        else if (RUST_TYPES.has(tok)) out += `<span class="hl-tac">${escapePackHtml(tok)}</span>`;
        else out += escapePackHtml(tok);
        last = m.index + tok.length;
      }
      if (last < codePart.length) out += escapePackHtml(codePart.slice(last));
      if (cmtPart) out += `<span class="hl-cmt">${escapePackHtml(cmtPart)}</span>`;
      return out;
    })
    .join('\n');
}

export const rustKaniPack = defineDomainPack({
  manifest: {
    sdk_version: '1.0',
    id: 'rust-kani@v1',
    name: 'Rust & Kani Bounded Model Checking Pack',
    version: '1.0.0',
    vertical: 'systems_fv',
    description:
      'Commercial Pack #3 for deterministic Rust systems verification via Kani CBMC harnesses, safety specs, counterexample traces, and memory-safe patches.',
    file_extensions: ['.rs'],
    node_types: [
      {
        type: 'SafetySpec',
        description: 'Frozen Rust safety/functional contract signed off before automated bounty payout.',
        default_artifact_type: 'literature_check',
        requires_verified_parent_types: [],
        badge_color: '#f59e0b',
      },
      {
        type: 'KaniHarness',
        description: 'Bounded model-checking proof harness (`#[kani::proof]`) verified with zero assertion or UB failures.',
        default_artifact_type: 'lemma',
        requires_verified_parent_types: ['SafetySpec'],
        badge_color: '#10b981',
      },
      {
        type: 'Counterexample',
        description: 'Concrete input witness reproducing a panic, overflow, or safety invariant violation.',
        default_artifact_type: 'script',
        requires_verified_parent_types: [],
        badge_color: '#ef4444',
      },
      {
        type: 'Patch',
        description: 'Memory-safe Rust implementation passing all frozen Kani proof harnesses and unit tests.',
        default_artifact_type: 'solution',
        requires_verified_parent_types: ['SafetySpec'],
        badge_color: '#3b82f6',
      },
    ],
    verifier: {
      type: 'oci_container',
      default_image: 'caisson/verifier-rust-kani:v1',
      deterministic: true,
      default_timeout_seconds: 180,
      default_require_precheck: false,
      default_merge_target: 'repo_root',
      default_environment_version: 'rustc:1.85.0@kani:0.60.0',
      protected_paths: ['Cargo.lock', 'specs/', 'tests/frozen/'],
      verifier_dir: 'packs/rust-kani/verifier',
    },
    bounty_eligible: true,
    precheck_command: 'cargo kani --offline',
    tags: ['rust', 'kani', 'cbmc', 'formal-verification', 'systems'],
  },

  scanStaticTripwire(_filePath, content, envLockCfg = {}) {
    return scanRustKaniStaticTripwire(content, {
      allowUnsafe: Boolean(envLockCfg.allow_unsafe),
    });
  },

  formatMountedDependency(input) {
    const safeDir = sanitizeModuleIdentifier(input.artifact_id);
    const fileName = path.posix.basename(input.payload_path);
    return {
      safe_dir: safeDir,
      file_name: fileName,
      mounted_path: `${safeDir}/${fileName}`,
      module_name: `caisson_deps::${safeDir}`,
    };
  },

  parseVerifierErrors: parseRustKaniVerifierErrors,
  renderCodeHtml: highlightRust,
  renderProseHtml(text) {
    return escapePackHtml(text);
  },
});
