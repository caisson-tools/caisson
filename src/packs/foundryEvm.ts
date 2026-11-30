// src/packs/foundryEvm.ts
// Commercial Domain Pack #2: `foundry-evm@v1` (Smart-Contract Formal Verification & Security)
// Built exclusively on the public Domain Pack SDK (`defineDomainPack`).
// Reference: docs/02 §2 & docs/08 §3 (Web3 / ZK FV: Foundry, Halmos, Certora)

import path from 'node:path';
import {
  defineDomainPack,
  escapePackHtml,
  sanitizeModuleIdentifier,
  type ParsedVerifierDiagnostic,
  type StaticTripwireResult,
} from './sdk.js';

/**
 * Strips Solidity block comments (`/* ... *\/`), line comments (`// ...`), and string literals
 * while preserving newline line numbers for exact tripwire diagnostics.
 */
export function stripSolidityCommentsAndStrings(src: string): string {
  const out: string[] = [];
  const n = src.length;
  let i = 0;
  let inBlock = false;
  let quoteChar: '"' | "'" | null = null;

  while (i < n) {
    const ch = src[i];
    const nxt = i + 1 < n ? src[i + 1] : '';

    if (inBlock) {
      if (ch === '*' && nxt === '/') {
        inBlock = false;
        i += 2;
      } else {
        if (ch === '\n') out.push('\n');
        i += 1;
      }
    } else if (quoteChar) {
      if (ch === '\\' && i + 1 < n) {
        if (nxt === '\n') out.push('\n');
        i += 2;
      } else if (ch === quoteChar) {
        quoteChar = null;
        i += 1;
      } else {
        if (ch === '\n') out.push('\n');
        i += 1;
      }
    } else if (ch === '/' && nxt === '*') {
      inBlock = true;
      i += 2;
    } else if (ch === '/' && nxt === '/') {
      while (i < n && src[i] !== '\n') i += 1;
    } else if (ch === '"' || ch === "'") {
      quoteChar = ch;
      out.push('""');
      i += 1;
    } else {
      out.push(ch);
      i += 1;
    }
  }
  return out.join('');
}

const SOLIDITY_BANNED_PATTERNS: ReadonlyArray<readonly [string, RegExp]> = [
  ['vacuous_vm_assume_false', /\bvm\.assume\s*\(\s*false\s*\)/],
  ['vm_skip_bypass', /\bvm\.skip\s*\(\s*true\s*\)/],
  ['vm_ffi_escape', /\bvm\.ffi\s*\(/],
  ['vm_read_file_escape', /\bvm\.(?:readFile|readFileBinary|writeFile|removeFile|envString|envUint|envBytes)\s*\(/],
  ['vm_etch_bypass', /\bvm\.etch\s*\(/],
  ['vm_store_tamper', /\bvm\.store\s*\(/],
  ['selfdestruct_hazard', /\bselfdestruct\s*\(/],
  ['empty_invariant_body', /\bfunction\s+invariant_[A-Za-z0-9_]*\s*\([^)]*\)[^{]*\{\s*\}/],
];

/**
 * Stage 0/1 Solidity / Foundry static tripwire blocking cheatcode sandboxing escapes,
 * vacuous `vm.assume(false)` proofs, `vm.skip(true)`, and empty invariant stubs.
 */
export function scanSolidityStaticTripwire(
  src: string,
  opts: { allowVmStore?: boolean; allowVmEtch?: boolean } = {},
): StaticTripwireResult {
  const cleaned = stripSolidityCommentsAndStrings(src);
  for (const [rule, rx] of SOLIDITY_BANNED_PATTERNS) {
    if (rule === 'vm_store_tamper' && opts.allowVmStore) continue;
    if (rule === 'vm_etch_bypass' && opts.allowVmEtch) continue;
    const m = rx.exec(cleaned);
    if (m) {
      const line = cleaned.slice(0, m.index).split('\n').length;
      return {
        ok: false,
        rule,
        line,
        severity: 'reward_hack',
        message: `REJECTED [foundry_tripwire]: Blocked \`${rule}\` at line ${line}`,
      };
    }
  }
  return { ok: true };
}

/**
 * Parses `forge test` / `halmos` / `solc` output into structured diagnostics.
 */
export function parseFoundryVerifierErrors(logs: string): ParsedVerifierDiagnostic[] {
  const out: ParsedVerifierDiagnostic[] = [];
  const lines = logs.split(/\r?\n/);
  const failTestRx = /^\[FAIL(?:\.\s*Reason:\s*([^\]]+))?\]\s+([A-Za-z0-9_]+\([^)]*\))\s*(.*)$/;
  const solcLocRx = /^-->\s*([^:\s]+):(\d+):(\d+)$/;
  const tripwireRx = /^REJECTED\s+\[([^\]]+)\]:\s*(.+)$/;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    const fm = failTestRx.exec(line);
    if (fm) {
      out.push({
        severity: 'error',
        code: 'FORGE_TEST_FAIL',
        message: `${fm[2]}${fm[1] ? `: ${fm[1].trim()}` : ''} ${fm[3] ?? ''}`.trim(),
      });
      continue;
    }
    const sm = solcLocRx.exec(line);
    if (sm) {
      const prev = i > 0 ? lines[i - 1].trim() : 'Solidity compiler error';
      out.push({
        severity: 'error',
        file: sm[1],
        line: Number(sm[2]),
        column: Number(sm[3]),
        code: 'SOLC_ERROR',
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

const SOL_KEYWORDS = new Set([
  'pragma', 'solidity', 'import', 'contract', 'interface', 'library', 'abstract', 'struct', 'enum',
  'event', 'error', 'modifier', 'function', 'constructor', 'fallback', 'receive', 'mapping',
  'public', 'private', 'internal', 'external', 'view', 'pure', 'payable', 'virtual', 'override',
  'immutable', 'constant', 'memory', 'storage', 'calldata', 'returns', 'return', 'require',
  'revert', 'assert', 'emit', 'if', 'else', 'for', 'while', 'unchecked', 'assembly', 'using',
]);

const SOL_TYPES = new Set([
  'uint256', 'uint128', 'uint64', 'uint32', 'uint8', 'int256', 'address', 'bool', 'bytes', 'bytes32', 'string',
]);

const SOL_HAZARDS = new Set(['selfdestruct', 'delegatecall', 'ffi']);

/** XSS-safe Solidity syntax highlighter for Web Explorer views. */
export function highlightSolidity(source: string): string {
  return source
    .split('\n')
    .map((line) => {
      const cmtIdx = line.indexOf('//');
      const codePart = cmtIdx >= 0 ? line.slice(0, cmtIdx) : line;
      const cmtPart = cmtIdx >= 0 ? line.slice(cmtIdx) : '';
      const tokenRx = /("(?:[^"\\]|\\.)*"|\b[A-Za-z_][A-Za-z0-9_]*\b|\b0x[0-9a-fA-F]+\b|\b\d+\b)/g;
      let out = '';
      let last = 0;
      let m: RegExpExecArray | null;
      while ((m = tokenRx.exec(codePart)) !== null) {
        if (m.index > last) out += escapePackHtml(codePart.slice(last, m.index));
        const tok = m[0];
        if (tok.startsWith('"')) out += `<span class="hl-str">${escapePackHtml(tok)}</span>`;
        else if (/^(?:0x|\d)/.test(tok)) out += `<span class="hl-num">${escapePackHtml(tok)}</span>`;
        else if (SOL_HAZARDS.has(tok)) out += `<span class="hl-err">${escapePackHtml(tok)}</span>`;
        else if (SOL_KEYWORDS.has(tok)) out += `<span class="hl-kw">${escapePackHtml(tok)}</span>`;
        else if (SOL_TYPES.has(tok)) out += `<span class="hl-tac">${escapePackHtml(tok)}</span>`;
        else out += escapePackHtml(tok);
        last = m.index + tok.length;
      }
      if (last < codePart.length) out += escapePackHtml(codePart.slice(last));
      if (cmtPart) out += `<span class="hl-cmt">${escapePackHtml(cmtPart)}</span>`;
      return out;
    })
    .join('\n');
}

export const foundryEvmPack = defineDomainPack({
  manifest: {
    sdk_version: '1.0',
    id: 'foundry-evm@v1',
    name: 'Foundry & Halmos EVM Security Verification Pack',
    version: '1.0.0',
    vertical: 'smart_contracts',
    description:
      'Commercial Pack #2 for deterministic EVM smart-contract verification: Foundry invariant fuzzing, Halmos symbolic checks, exploit PoC reproduction, and gas-bounded patches.',
    file_extensions: ['.sol', '.t.sol', '.s.sol'],
    node_types: [
      {
        type: 'AuditSpec',
        description: 'Frozen protocol invariant specification and threat model signed off before bounty payout.',
        default_artifact_type: 'literature_check',
        requires_verified_parent_types: [],
        badge_color: '#f59e0b',
      },
      {
        type: 'Invariant',
        description: 'Stateful Foundry / Halmos invariant property proved across all reachable contract transitions.',
        default_artifact_type: 'lemma',
        requires_verified_parent_types: ['AuditSpec'],
        badge_color: '#10b981',
      },
      {
        type: 'ExploitPoC',
        description: 'Deterministic Foundry test demonstrating an invariant violation or economic exploit witness.',
        default_artifact_type: 'script',
        requires_verified_parent_types: [],
        badge_color: '#ef4444',
      },
      {
        type: 'Patch',
        description: 'Minimal Solidity remediation passing all frozen invariants and regression tests without modifying protected specs.',
        default_artifact_type: 'solution',
        requires_verified_parent_types: ['AuditSpec'],
        badge_color: '#3b82f6',
      },
      {
        type: 'GasBenchmark',
        description: 'Verified EVM gas optimization maintaining semantic equivalence under differential Foundry checks.',
        default_artifact_type: 'solution',
        requires_verified_parent_types: [],
        badge_color: '#8b5cf6',
      },
    ],
    verifier: {
      type: 'oci_container',
      default_image: 'caisson/verifier-foundry-evm:v1',
      deterministic: true,
      default_timeout_seconds: 180,
      default_require_precheck: false,
      default_merge_target: 'repo_root',
      default_environment_version: 'foundry:v1.0.0@solc:0.8.28',
      protected_paths: ['test/frozen/', 'spec/', 'foundry.toml'],
      verifier_dir: 'packs/foundry-evm/verifier',
    },
    bounty_eligible: true,
    precheck_command: 'forge test --offline --no-match-path "test/live/*"',
    tags: ['evm', 'solidity', 'foundry', 'halmos', 'smart-contracts', 'security'],
  },

  scanStaticTripwire(_filePath, content, envLockCfg = {}) {
    return scanSolidityStaticTripwire(content, {
      allowVmStore: Boolean(envLockCfg.allow_vm_store),
      allowVmEtch: Boolean(envLockCfg.allow_vm_etch),
    });
  },

  formatMountedDependency(input) {
    const safeDir = sanitizeModuleIdentifier(input.artifact_id);
    const fileName = path.posix.basename(input.payload_path);
    return {
      safe_dir: safeDir,
      file_name: fileName,
      mounted_path: `${safeDir}/${fileName}`,
      module_name: `src/deps/${safeDir}/${fileName}`,
    };
  },

  parseVerifierErrors: parseFoundryVerifierErrors,
  renderCodeHtml: highlightSolidity,
  renderProseHtml(text) {
    return escapePackHtml(text).replace(
      /\b(CRITICAL|HIGH|MEDIUM|LOW)\b/g,
      '<span class="badge">$1</span>',
    );
  },
});
