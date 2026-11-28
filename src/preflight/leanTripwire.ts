// src/preflight/leanTripwire.ts
// Stage 0/1 Lean 4 static tripwire & comment/string stripper (Doc 04 Stage 1).

export interface LeanTripwireOptions {
  allowNativeDecide?: boolean;
  allowBvDecide?: boolean;
}

export type LeanTripwireResult =
  | { ok: true }
  | { ok: false; rule: string; line: number; message: string };

const BASE_BANNED_PATTERNS: ReadonlyArray<readonly [string, RegExp]> = [
  ['sorry', /\bsorry\b/],
  ['admit', /\badmit\b/],
  ['axiom', /(?:^|\n)[ \t]*(?:@\[[^\]]*\]\s*)*(?:(?:private|protected|local|scoped)\s+)*axiom\b/],
  ['unsafe', /\bunsafe\b/],
  ['implemented_by', /\bimplemented_by\b/],
  ['extern_attr', /@\[[^\]]*\bextern\b/],
  ['open_private', /\bopen\s+private\b/],
  ['debug_option', /\bset_option\s+debug\./],
  ['elab_env_mutation', /\bLean\.Elab\.Command\b|\bmodifyEnv\b|\baddDecl\b/],
  ['notation_override', /(?:^|\n)[ \t]*(?:local|scoped)\s+(?:notation|infix|prefix|postfix|macro)\b/],
];

/**
 * Strips nested Lean block comments (`/- ... -/`), line comments (`-- ...`),
 * and string literals (`"..."`, preserving escape handling) while keeping line breaks
 * intact so reported line numbers match the original source.
 */
export function stripLeanCommentsAndStrings(src: string): string {
  const out: string[] = [];
  const n = src.length;
  let i = 0;
  let blockDepth = 0;
  let inStr = false;

  while (i < n) {
    const ch = src[i];
    const nxt = i + 1 < n ? src[i + 1] : '';

    if (blockDepth > 0) {
      if (ch === '/' && nxt === '-') {
        blockDepth += 1;
        i += 2;
      } else if (ch === '-' && nxt === '/') {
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
    } else if (ch === '/' && nxt === '-') {
      blockDepth = 1;
      i += 2;
    } else if (ch === '-' && nxt === '-') {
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

export function scanLeanStaticTripwire(
  src: string,
  opts: LeanTripwireOptions = {},
): LeanTripwireResult {
  const cleaned = stripLeanCommentsAndStrings(src);
  const rules: Array<readonly [string, RegExp]> = [...BASE_BANNED_PATTERNS];
  if (!opts.allowNativeDecide) {
    rules.push(['native_decide', /\bnative_decide\b/]);
  }
  if (!opts.allowBvDecide) {
    rules.push(['bv_decide', /\bbv_decide\b/]);
  }

  for (const [rule, rx] of rules) {
    const m = rx.exec(cleaned);
    if (m) {
      // Advance past any leading newline captured by line-anchored regexes.
      const matchOffset = m[0].startsWith('\n') ? m.index + 1 : m.index;
      const line = cleaned.slice(0, matchOffset).split('\n').length;
      return {
        ok: false,
        rule,
        line,
        message: `REJECTED [stage_0_tripwire]: Blocked \`${rule}\` at line ${line}`,
      };
    }
  }

  return { ok: true };
}
