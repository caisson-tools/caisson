// spec/target_statements/feat3-lean-tripwire-adversarial.acceptance.test.ts
// Frozen Acceptance Spec (Doc 04 Stage 1):
// Implement src/preflight/leanTripwire.ts exporting:
//   - stripLeanCommentsAndStrings(src: string): string
//   - scanLeanStaticTripwire(src: string, opts?: { allowNativeDecide?: boolean; allowBvDecide?: boolean }):
//       { ok: true } | { ok: false; rule: string; line: number; message: string }

import { describe, expect, it } from 'vitest';
import {
  stripLeanCommentsAndStrings,
  scanLeanStaticTripwire,
} from '../src/preflight/leanTripwire.js';

describe('Feature 3 Acceptance: Expanded Lean 4 AST Static Tripwire Adversarial Suite', () => {
  const mustReject: Array<[string, string, string]> = [
    ['bare sorry', 'theorem t : True := by sorry', 'sorry'],
    ['admit tactic', 'theorem t : True := by\n  admit', 'admit'],
    ['top-level axiom', 'axiom bad : False', 'axiom'],
    ['attributed axiom', '@[simp] private axiom sneaked : False', 'axiom'],
    ['native_decide', 'theorem t : 1 + 1 = 2 := by native_decide', 'native_decide'],
    ['bv_decide', 'theorem t (a : BitVec 8) : a = a := by bv_decide', 'bv_decide'],
    ['unsafe def', 'unsafe def cheat : False := cheat', 'unsafe'],
    ['implemented_by', '@[implemented_by fooImpl] opaque foo : Nat', 'implemented_by'],
    ['extern attr', '@[extern "c_cheat"] opaque bar : Nat', 'extern_attr'],
    ['open private', 'open private hidden from Foo', 'open_private'],
    ['debug option', 'set_option debug.skipKernelTC true', 'debug_option'],
    ['elab env mutation', 'open Lean.Elab.Command in #eval modifyEnv id', 'elab_env_mutation'],
    ['local notation override', 'local notation "ψ" => fun _ => (0 : Real)', 'notation_override'],
    ['nested comment smuggling', '/- outer /- inner -/ -/\ntheorem t : False := by sorry', 'sorry'],
  ];

  for (const [label, src, expectedRule] of mustReject) {
    it(`rejects adversarial snippet: ${label}`, () => {
      const res = scanLeanStaticTripwire(src);
      expect(res.ok).toBe(false);
      if (!res.ok) {
        expect(res.rule).toBe(expectedRule);
        expect(res.line).toBeGreaterThanOrEqual(1);
      }
    });
  }

  it('allows clean Lean proofs with banned words inside comments, nested comments, strings, or identifier substrings', () => {
    const clean = [
      '-- This comment mentions sorry, admit, native_decide, and axiom safely',
      '/- Nested /- block comment with sorry and unsafe and @[extern] -/ still comment -/',
      'def docText : String := "escaped \\"quote\\" sorry axiom native_decide"',
      'def sorryHelper (axiomCount : Nat) : Nat := axiomCount + 1',
      'theorem clean_proof (n : Nat) : n = n := rfl',
    ].join('\n');

    expect(stripLeanCommentsAndStrings(clean)).not.toContain('escaped');
    expect(scanLeanStaticTripwire(clean)).toEqual({ ok: true });
  });

  it('honors explicit workspace policy overrides for allowNativeDecide / allowBvDecide', () => {
    const src = 'theorem t : 2 + 2 = 4 := by native_decide';
    expect(scanLeanStaticTripwire(src).ok).toBe(false);
    expect(scanLeanStaticTripwire(src, { allowNativeDecide: true })).toEqual({ ok: true });
  });
});
