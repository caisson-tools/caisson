// src/audit/stageB.ts
// Stage B — Blind Multi-Model Back-Translation & Adversarial Attack (Doc 05 §2.1, E2-2).

import { stripLeanCommentsAndStrings } from '../preflight/leanTripwire.js';
import { BlindAuditorVerdictSchema, type BlindAuditorVerdict } from './receiptSchema.js';

export interface BlindAuditPromptInput {
  nodeId: string;
  targetLeanSource: string;
  environmentVersion: string;
  detectedTraps?: string[];
}

export interface BlindAuditPrompt {
  node_id: string;
  stripped_lean_code: string;
  system_prompt: string;
  user_prompt: string;
}

export interface BlindAuditorProvider {
  agentId: string;
  modelFamily: string;
  evaluate: (prompt: BlindAuditPrompt) => Promise<Omit<BlindAuditorVerdict, 'agent_id' | 'model_family'> & {
    agent_id?: string;
    model_family?: string;
  }>;
}

export interface StageBResult {
  status: 'pass' | 'disputed' | 'fail';
  distinct_model_families: string[];
  auditors: BlindAuditorVerdict[];
  defects_found: string[];
  errors: string[];
  prompt: BlindAuditPrompt;
}

/**
 * Builds a strictly blind Stage B back-translation & red-team prompt.
 * All Lean comments (`--`, `/- ... -/`, docstrings) are stripped from the target code
 * so blind auditors cannot anchor on author prose or upstream citations.
 */
export function buildBlindAuditPrompt(input: BlindAuditPromptInput): BlindAuditPrompt {
  const strippedLeanCode = stripLeanCommentsAndStrings(input.targetLeanSource)
    .replace(/\n{3,}/g, '\n\n')
    .trim();

  const trapSection =
    input.detectedTraps && input.detectedTraps.length > 0
      ? `\nStatic domain-trap heuristics flagged for explicit inspection:\n${input.detectedTraps
          .map((t) => `- ${t}`)
          .join('\n')}\n`
      : '';

  const systemPrompt = [
    'You are an independent formal-mathematics auditor performing a BLIND Stage B FormalizationAudit.',
    'Original prose, paper statements, comments, and candidate proofs have been intentionally withheld.',
    'Your job:',
    '1. Back-translate the Lean 4 statement literally into precise mathematical English (domains, quantifiers, typeclasses, edge cases).',
    '2. Red-team the statement for Lean 4 junk-value / vacuity exploits:',
    '   - Natural-number truncated subtraction (a - b = 0 when b > a)',
    '   - Total-function junk values (x / 0 = 0, 0^0 = 1, Real.log 0 = 0, sInf/sSup/tsum on empty/divergent sets)',
    '   - Zero-origin indexing, missing typeclass hypotheses, vacuous hypotheses, unintended hypothesis strengthening',
    '   - Existential Prop vs constructive Type mismatch',
    '3. Return STRICT JSON only: {"verdict":"faithful"|"disputed"|"defective","back_translation":"...","notes":"...","defects_found":[]}.',
  ].join('\n');

  const userPrompt = [
    `Node ID: ${input.nodeId}`,
    `Pinned Environment: ${input.environmentVersion}`,
    trapSection,
    '```lean',
    strippedLeanCode,
    '```',
    '',
    'Inspect the formal statement strictly on its own merits and output the JSON verdict.',
  ].join('\n');

  return {
    node_id: input.nodeId,
    stripped_lean_code: strippedLeanCode,
    system_prompt: systemPrompt,
    user_prompt: userPrompt,
  };
}

/**
 * Evaluates Stage B consensus across pre-recorded verdicts or live pluggable auditor providers.
 * Enforces Doc 05 §2.1: at least 2 distinct model families must agree (`verdict === 'faithful'`).
 */
export function evaluateStageBConsensus(
  auditors: BlindAuditorVerdict[],
  prompt: BlindAuditPrompt,
): StageBResult {
  const errors: string[] = [];
  const validated: BlindAuditorVerdict[] = [];

  for (const raw of auditors) {
    const parsed = BlindAuditorVerdictSchema.safeParse(raw);
    if (!parsed.success) {
      errors.push(`Invalid blind auditor verdict: ${parsed.error.issues.map((i) => i.message).join('; ')}`);
    } else {
      validated.push(parsed.data);
    }
  }

  const distinctFamilies = Array.from(
    new Set(validated.map((a) => a.model_family.trim().toLowerCase())),
  );
  if (distinctFamilies.length < 2) {
    errors.push(
      `Stage B requires >= 2 distinct model families; received ${distinctFamilies.length} (${distinctFamilies.join(', ') || 'none'})`,
    );
  }

  const defectsFound = validated.flatMap((a) => {
    const explicit = a.defects_found ?? [];
    if (a.verdict === 'defective' && explicit.length === 0) {
      return [`[${a.model_family}] ${a.notes}`];
    }
    return explicit.map((d) => `[${a.model_family}] ${d}`);
  });

  let status: 'pass' | 'disputed' | 'fail';
  if (validated.some((a) => a.verdict === 'defective')) {
    status = 'fail';
  } else if (errors.length > 0 || validated.some((a) => a.verdict === 'disputed')) {
    status = 'disputed';
  } else {
    status = 'pass';
  }

  return {
    status,
    distinct_model_families: distinctFamilies,
    auditors: validated,
    defects_found: defectsFound,
    errors,
    prompt,
  };
}

/**
 * Runs Stage B dual-model blind back-translation using pluggable providers (or pre-supplied verdicts).
 */
export async function runStageBBlindAudit(params: {
  promptInput: BlindAuditPromptInput;
  providers?: BlindAuditorProvider[];
  recordedVerdicts?: BlindAuditorVerdict[];
}): Promise<StageBResult> {
  const prompt = buildBlindAuditPrompt(params.promptInput);

  if (params.recordedVerdicts && params.recordedVerdicts.length > 0) {
    return evaluateStageBConsensus(params.recordedVerdicts, prompt);
  }

  const providers = params.providers ?? [];
  const verdicts = await Promise.all(
    providers.map(async (provider) => {
      const res = await provider.evaluate(prompt);
      return BlindAuditorVerdictSchema.parse({
        ...res,
        agent_id: res.agent_id ?? provider.agentId,
        model_family: res.model_family ?? provider.modelFamily,
      });
    }),
  );

  return evaluateStageBConsensus(verdicts, prompt);
}
