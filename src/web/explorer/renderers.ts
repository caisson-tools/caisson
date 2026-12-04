// src/web/explorer/renderers.ts
// Lightweight XSS-safe HTML shell, Lean 4 syntax highlighter, LaTeX math prose formatter,
// and SVG Artifact Attribution Tree renderer (Epic 3 / E3-5).

import type { ArtifactLineageResult } from '../../memo/artifactIndex.js';
import { renderJsonLdScript } from '../seoRoutes.js';

export function escapeHtml(s: string): string {
  return String(s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

const LEAN_KEYWORDS = new Set([
  'import', 'open', 'namespace', 'end', 'section', 'variable', 'universe', 'set_option',
  'theorem', 'lemma', 'def', 'noncomputable', 'private', 'protected', 'structure', 'class',
  'instance', 'inductive', 'where', 'extends', 'deriving', 'example', 'axiom', 'opaque',
  'by', 'have', 'let', 'show', 'from', 'calc', 'match', 'with', 'if', 'then', 'else',
  'fun', 'forall', 'exists', 'in', 'do', 'return', 'for', 'abbrev', 'attribute',
]);

const LEAN_TACTICS = new Set([
  'exact', 'apply', 'intro', 'intros', 'rfl', 'simp', 'rw', 'rewrite', 'linarith', 'nlinarith',
  'omega', 'ring', 'field_simp', 'norm_num', 'positivity', 'aesop', 'tauto', 'decide', 'trivial',
  'refine', 'constructor', 'cases', 'rcases', 'obtain', 'induction', 'use', 'ext', 'funext',
  'congr', 'calc', 'filter_upwards', 'continuity', 'measurability', 'gcongr', 'bound',
]);

const LEAN_HAZARDS = new Set(['sorry', 'admit', 'native_decide', 'implemented_by']);

/**
 * Lightweight zero-dependency server-side Lean 4 syntax highlighter (always HTML-escaped).
 */
export function highlightLean4(source: string): string {
  const lines = source.split('\n');
  let inBlockComment = false;

  return lines
    .map((line) => {
      if (inBlockComment) {
        const endIdx = line.indexOf('-/');
        if (endIdx === -1) {
          return `<span class="hl-cmt">${escapeHtml(line)}</span>`;
        }
        inBlockComment = false;
        const head = line.slice(0, endIdx + 2);
        const tail = line.slice(endIdx + 2);
        return `<span class="hl-cmt">${escapeHtml(head)}</span>${highlightLeanLine(tail)}`;
      }

      const blockStart = line.indexOf('/-');
      if (blockStart !== -1 && !line.slice(0, blockStart).includes('--')) {
        const blockEnd = line.indexOf('-/', blockStart + 2);
        if (blockEnd === -1) {
          inBlockComment = true;
          return `${highlightLeanLine(line.slice(0, blockStart))}<span class="hl-cmt">${escapeHtml(line.slice(blockStart))}</span>`;
        }
        return (
          highlightLeanLine(line.slice(0, blockStart)) +
          `<span class="hl-cmt">${escapeHtml(line.slice(blockStart, blockEnd + 2))}</span>` +
          highlightLeanLine(line.slice(blockEnd + 2))
        );
      }

      return highlightLeanLine(line);
    })
    .join('\n');
}

function highlightLeanLine(line: string): string {
  const cmtIdx = line.indexOf('--');
  const codePart = cmtIdx >= 0 ? line.slice(0, cmtIdx) : line;
  const cmtPart = cmtIdx >= 0 ? line.slice(cmtIdx) : '';

  const tokenRx = /("(?:[^"\\]|\\.)*"|\b[A-Za-z_][A-Za-z0-9_']*\b|\b\d+(?:\.\d+)?\b|[∀∃→↔≤≥≠∑∫∏λℝℂℕℤ])/g;
  let out = '';
  let last = 0;
  let m: RegExpExecArray | null;
  while ((m = tokenRx.exec(codePart)) !== null) {
    if (m.index > last) out += escapeHtml(codePart.slice(last, m.index));
    const tok = m[0];
    if (tok.startsWith('"')) {
      out += `<span class="hl-str">${escapeHtml(tok)}</span>`;
    } else if (/^\d/.test(tok)) {
      out += `<span class="hl-num">${escapeHtml(tok)}</span>`;
    } else if (LEAN_HAZARDS.has(tok)) {
      out += `<span class="hl-err">${escapeHtml(tok)}</span>`;
    } else if (LEAN_KEYWORDS.has(tok)) {
      out += `<span class="hl-kw">${escapeHtml(tok)}</span>`;
    } else if (LEAN_TACTICS.has(tok)) {
      out += `<span class="hl-tac">${escapeHtml(tok)}</span>`;
    } else if (/^[∀∃→↔≤≥≠∑∫∏λℝℂℕℤ]$/.test(tok)) {
      out += `<span class="hl-sym">${escapeHtml(tok)}</span>`;
    } else {
      out += escapeHtml(tok);
    }
    last = m.index + tok.length;
  }
  if (last < codePart.length) out += escapeHtml(codePart.slice(last));
  if (cmtPart) out += `<span class="hl-cmt">${escapeHtml(cmtPart)}</span>`;
  return out;
}

const LATEX_SYMBOLS: ReadonlyArray<[RegExp, string]> = [
  [/\\mathbb\{C\}/g, 'ℂ'],
  [/\\mathbb\{R\}/g, 'ℝ'],
  [/\\mathbb\{N\}/g, 'ℕ'],
  [/\\mathbb\{Z\}/g, 'ℤ'],
  [/\\mathbb\{Q\}/g, 'ℚ'],
  [/\\zeta\b/g, 'ζ'],
  [/\\pi\b/g, 'π'],
  [/\\psi\b/g, 'ψ'],
  [/\\theta\b/g, 'θ'],
  [/\\lambda\b/g, 'λ'],
  [/\\Lambda\b/g, 'Λ'],
  [/\\sigma\b/g, 'σ'],
  [/\\epsilon\b|\\varepsilon\b/g, 'ε'],
  [/\\delta\b/g, 'δ'],
  [/\\alpha\b/g, 'α'],
  [/\\beta\b/g, 'β'],
  [/\\gamma\b/g, 'γ'],
  [/\\Gamma\b/g, 'Γ'],
  [/\\infty\b/g, '∞'],
  [/\\sum\b/g, '∑'],
  [/\\prod\b/g, '∏'],
  [/\\int\b/g, '∫'],
  [/\\forall\b/g, '∀'],
  [/\\exists\b/g, '∃'],
  [/\\le\b|\\leq\b/g, '≤'],
  [/\\ge\b|\\geq\b/g, '≥'],
  [/\\neq\b|\\ne\b/g, '≠'],
  [/\\approx\b/g, '≈'],
  [/\\sim\b/g, '∼'],
  [/\\to\b|\\rightarrow\b/g, '→'],
  [/\\leftrightarrow\b|\\iff\b/g, '↔'],
  [/\\in\b/g, '∈'],
  [/\\notin\b/g, '∉'],
  [/\\subset\b/g, '⊂'],
  [/\\subseteq\b/g, '⊆'],
  [/\\cdot\b/g, '·'],
  [/\\times\b/g, '×'],
  [/\\pm\b/g, '±'],
  [/\\overline\{([^}]+)\}/g, '$1̄'],
  [/\\Re\b/g, 'Re'],
  [/\\Im\b/g, 'Im'],
];

function prettyLatex(expr: string): string {
  let rendered = expr.trim();
  for (const [rx, sym] of LATEX_SYMBOLS) {
    rendered = rendered.replace(rx, sym);
  }
  return escapeHtml(rendered);
}

/**
 * Formats prose containing display LaTeX (`$$...$$`) and inline LaTeX (`$...$`) + inline code
 * into clean, strictly XSS-escaped HTML with `data-latex` attributes.
 */
export function renderLatexProse(text: string): string {
  const blocks = text.split(/\$\$([\s\S]+?)\$\$/g);
  const parts: string[] = [];

  for (let i = 0; i < blocks.length; i++) {
    if (i % 2 === 1) {
      const rawLatex = blocks[i].trim();
      parts.push(
        `<div class="math-block" data-latex="${escapeHtml(rawLatex)}">${prettyLatex(rawLatex)}</div>`,
      );
    } else {
      const seg = blocks[i];
      if (!seg) continue;
      // Handle inline `code` and $math$
      const inlineParts = seg.split(/(`[^`]+`|\$[^$\n]+?\$)/g);
      let html = '';
      for (const tok of inlineParts) {
        if (tok.startsWith('`') && tok.endsWith('`') && tok.length >= 2) {
          html += `<code>${escapeHtml(tok.slice(1, -1))}</code>`;
        } else if (tok.startsWith('$') && tok.endsWith('$') && tok.length >= 2) {
          const inner = tok.slice(1, -1);
          html += `<span class="math-inline" data-latex="${escapeHtml(inner)}">${prettyLatex(inner)}</span>`;
        } else {
          html += escapeHtml(tok).replace(/\n/g, '<br>');
        }
      }
      parts.push(html);
    }
  }

  return parts.join('');
}

export interface AttributionNodeMeta {
  id: string;
  title: string;
  artifact_type: string;
  reuse_count: number;
  author_agent_id: string;
}

/**
 * Renders a 3-tier SVG Attribution Tree (Upstream `derived_from` Ancestors -> Focal Artifact -> Downstream Reusers).
 */
export function renderAttributionTreeSvg(
  lineage: ArtifactLineageResult,
  metaById: Map<string, AttributionNodeMeta>,
  directEdges: Array<{ parent_id: string; child_id: string }>,
  opts?: { artifactHrefBuilder?: (artifactId: string) => string },
): string {
  const tiers: Array<{ label: string; ids: string[] }> = [];
  if (lineage.ancestors.length > 0) {
    tiers.push({ label: 'Upstream Dependencies (derived_from)', ids: lineage.ancestors });
  }
  tiers.push({ label: 'Focal Artifact', ids: [lineage.artifact_id] });
  if (lineage.descendants.length > 0) {
    tiers.push({ label: 'Downstream Reusers', ids: lineage.descendants });
  }

  const cardW = 210;
  const cardH = 62;
  const hGap = 28;
  const vGap = 64;
  const padX = 28;
  const padY = 28;

  const maxRow = Math.max(1, ...tiers.map((t) => t.ids.length));
  const width = Math.max(460, padX * 2 + maxRow * cardW + (maxRow - 1) * hGap);
  const height = padY * 2 + tiers.length * cardH + Math.max(0, tiers.length - 1) * vGap;

  const pos = new Map<string, { x: number; y: number }>();
  const nodesSvg: string[] = [];

  tiers.forEach((tier, tIdx) => {
    const rowW = tier.ids.length * cardW + Math.max(0, tier.ids.length - 1) * hGap;
    const startX = Math.max(padX, Math.round((width - rowW) / 2));
    const y = padY + tIdx * (cardH + vGap);

    tier.ids.forEach((id, idx) => {
      const x = startX + idx * (cardW + hGap);
      pos.set(id, { x, y });
      const meta = metaById.get(id);
      const isFocal = id === lineage.artifact_id;
      const isDeadEnd = meta?.artifact_type === 'dead_end';
      const fill = isFocal ? '#eff6ff' : isDeadEnd ? '#fef2f2' : '#f8fafc';
      const stroke = isFocal ? '#2563eb' : isDeadEnd ? '#ef4444' : '#94a3b8';
      const title = meta?.title ?? id;
      const shortTitle = title.length > 26 ? `${title.slice(0, 25)}…` : title;
      const href = opts?.artifactHrefBuilder
        ? opts.artifactHrefBuilder(id)
        : `/explore/artifacts/${encodeURIComponent(id)}`;

      nodesSvg.push(
        `<a href="${href}">`,
        `  <g transform="translate(${x}, ${y})">`,
        `    <rect width="${cardW}" height="${cardH}" rx="8" fill="${fill}" stroke="${stroke}" stroke-width="${isFocal ? 2.5 : 1.5}" />`,
        `    <text x="10" y="21" font-size="11.5" font-weight="600" fill="#0f172a" font-family="ui-sans-serif, system-ui, sans-serif">${escapeHtml(shortTitle)}</text>`,
        `    <text x="10" y="38" font-size="10" fill="#475569" font-family="ui-monospace, SFMono-Regular, monospace">${escapeHtml(id.slice(0, 26))}</text>`,
        `    <text x="10" y="53" font-size="9.5" fill="#334155" font-family="ui-sans-serif, system-ui, sans-serif">${escapeHtml(meta?.artifact_type ?? 'artifact')} · reuse: ${meta?.reuse_count ?? 0}</text>`,
        `  </g>`,
        `</a>`,
      );
    });
  });

  const edgeSvg: string[] = [];
  for (const e of directEdges) {
    const p = pos.get(e.parent_id);
    const c = pos.get(e.child_id);
    if (!p || !c) continue;
    const x1 = Math.round(p.x + cardW / 2);
    const y1 = p.y + cardH;
    const x2 = Math.round(c.x + cardW / 2);
    const y2 = c.y;
    const midY = Math.round((y1 + y2) / 2);
    edgeSvg.push(
      `<path d="M ${x1} ${y1} C ${x1} ${midY}, ${x2} ${midY}, ${x2} ${y2}" fill="none" stroke="#64748b" stroke-width="1.6" marker-end="url(#attr-arrow)" />`,
    );
  }

  return [
    `<div class="dag-svg-wrap">`,
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${width} ${height}" width="${width}" height="${height}" role="img" aria-label="Artifact Attribution Tree">`,
    `<defs><marker id="attr-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#64748b" /></marker></defs>`,
    `<g class="attr-edges">${edgeSvg.join('\n')}</g>`,
    `<g class="attr-nodes">${nodesSvg.join('\n')}</g>`,
    `</svg>`,
    `</div>`,
  ].join('\n');
}

export interface ScoreProgressionPoint {
  index: number;
  score: number;
  artifactId: string | null;
  authorLabel: string;
  createdAt: string;
  isNewBest: boolean;
}

/**
 * Pure SSR zero-JS SVG Score Progression Chart for Continuous-Score Optimization Arenas (U4-2).
 * Renders individual verified submissions plus the monotonic best-score frontier under strict CSP.
 */
export function renderScoreProgressionSvg(
  points: ReadonlyArray<ScoreProgressionPoint>,
  direction: 'maximize' | 'minimize' = 'maximize',
  title = 'Score Progression',
  opts?: { artifactHrefBuilder?: (artifactId: string) => string },
): string {
  const width = 760;
  const height = 240;
  const padL = 64;
  const padR = 26;
  const padT = 26;
  const padB = 38;
  const plotW = width - padL - padR;
  const plotH = height - padT - padB;

  if (points.length === 0) {
    return [
      '<div class="dag-svg-wrap">',
      `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${width} 120" width="${width}" height="120" role="img" aria-label="${escapeHtml(title)}">`,
      `<rect x="1" y="1" width="${width - 2}" height="118" rx="8" fill="#f8fafc" stroke="#cbd5e1" />`,
      `<text x="${Math.round(width / 2)}" y="64" text-anchor="middle" font-size="13" fill="#64748b" font-family="ui-sans-serif, system-ui, sans-serif">No verified optimization scores yet — submit a solution to establish the baseline frontier.</text>`,
      '</svg>',
      '</div>',
    ].join('\n');
  }

  const scores = points.map((p) => p.score);
  const rawMin = Math.min(...scores);
  const rawMax = Math.max(...scores);
  const span = rawMax - rawMin;
  const padY = span > 1e-9 ? span * 0.14 : Math.max(0.5, Math.abs(rawMax) * 0.1 + 0.1);
  const yMin = rawMin - padY;
  const yMax = rawMax + padY;

  const toX = (idx: number): number => {
    if (points.length === 1) return Math.round(padL + plotW / 2);
    return Number((padL + (idx / (points.length - 1)) * plotW).toFixed(1));
  };
  const toY = (val: number): number => {
    const ratio = (val - yMin) / (yMax - yMin || 1);
    return Number((padT + (1 - ratio) * plotH).toFixed(1));
  };

  const formatTick = (v: number): string => {
    if (Math.abs(v) >= 1000) return v.toFixed(1);
    if (Math.abs(v) >= 10) return v.toFixed(2);
    return v.toFixed(4);
  };

  const gridLines: string[] = [];
  const tickCount = 4;
  for (let i = 0; i <= tickCount; i++) {
    const val = yMin + ((yMax - yMin) * i) / tickCount;
    const y = toY(val);
    gridLines.push(
      `<line x1="${padL}" y1="${y}" x2="${width - padR}" y2="${y}" stroke="#e2e8f0" stroke-width="1" />`,
      `<text x="${padL - 8}" y="${(y + 4).toFixed(1)}" text-anchor="end" font-size="10" fill="#64748b" font-family="ui-monospace, SFMono-Regular, monospace">${escapeHtml(formatTick(val))}</text>`,
    );
  }

  // Compute monotonic running-best frontier polyline
  let runningBest = points[0]!.score;
  const frontierCoords: string[] = [];
  const allCoords: string[] = [];
  const circlesSvg: string[] = [];

  points.forEach((p, idx) => {
    const improved =
      idx === 0 || (direction === 'maximize' ? p.score > runningBest : p.score < runningBest);
    if (improved) runningBest = p.score;
    const cx = toX(idx);
    const cy = toY(p.score);
    const fy = toY(runningBest);
    allCoords.push(`${cx},${cy}`);
    frontierCoords.push(`${cx},${fy}`);
    const isBest = p.isNewBest || improved;
    const fill = isBest ? '#059669' : '#64748b';
    const r = isBest ? 5 : 3.5;
    const label = `#${p.index} · score=${formatTick(p.score)} · ${p.authorLabel}${isBest ? ' (new best)' : ''}`;
    const dot = `<circle cx="${cx}" cy="${cy}" r="${r}" fill="${fill}" stroke="#ffffff" stroke-width="1.5"><title>${escapeHtml(label)}</title></circle>`;
    if (p.artifactId) {
      const href = opts?.artifactHrefBuilder
        ? opts.artifactHrefBuilder(p.artifactId)
        : `/explore/artifacts/${encodeURIComponent(p.artifactId)}`;
      circlesSvg.push(`<a href="${escapeHtml(href)}">${dot}</a>`);
    } else {
      circlesSvg.push(dot);
    }
  });

  const dirLabel = direction === 'minimize' ? 'Lower is better ↓' : 'Higher is better ↑';

  return [
    '<div class="dag-svg-wrap">',
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${width} ${height}" width="${width}" height="${height}" role="img" aria-label="${escapeHtml(title)}">`,
    `<rect x="0" y="0" width="${width}" height="${height}" rx="8" fill="#ffffff" />`,
    `<text x="${padL}" y="16" font-size="11.5" font-weight="700" fill="#0f172a" font-family="ui-sans-serif, system-ui, sans-serif">${escapeHtml(title)}</text>`,
    `<text x="${width - padR}" y="16" text-anchor="end" font-size="10.5" font-weight="600" fill="#059669" font-family="ui-sans-serif, system-ui, sans-serif">${escapeHtml(dirLabel)}</text>`,
    gridLines.join('\n'),
    `<line x1="${padL}" y1="${padT}" x2="${padL}" y2="${height - padB}" stroke="#94a3b8" stroke-width="1.2" />`,
    `<line x1="${padL}" y1="${height - padB}" x2="${width - padR}" y2="${height - padB}" stroke="#94a3b8" stroke-width="1.2" />`,
    points.length > 1
      ? `<polyline fill="none" stroke="#cbd5e1" stroke-width="1.5" stroke-dasharray="4 3" points="${allCoords.join(' ')}" />`
      : '',
    points.length > 1
      ? `<polyline fill="none" stroke="#059669" stroke-width="2.4" points="${frontierCoords.join(' ')}" />`
      : '',
    circlesSvg.join('\n'),
    `<text x="${padL}" y="${height - 12}" font-size="10" fill="#64748b" font-family="ui-monospace, SFMono-Regular, monospace">Submission #1</text>`,
    points.length > 1
      ? `<text x="${width - padR}" y="${height - 12}" text-anchor="end" font-size="10" fill="#64748b" font-family="ui-monospace, SFMono-Regular, monospace">Submission #${points.length}</text>`
      : '',
    '</svg>',
    '</div>',
  ].join('\n');
}

const EXPLORER_CSS = `
:root {
  --bg: #f8fafc;
  --surface: #ffffff;
  --border: #e2e8f0;
  --text: #0f172a;
  --muted: #475569;
  --accent: #2563eb;
  --code-bg: #0f172a;
  --code-fg: #e2e8f0;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
  background: var(--bg);
  color: var(--text);
  line-height: 1.55;
}
header.topbar {
  background: #0f172a;
  color: #f8fafc;
  padding: 0.85rem 1.5rem;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 1rem;
  flex-wrap: wrap;
}
header.topbar a { color: #e2e8f0; text-decoration: none; font-weight: 500; }
header.topbar a:hover, header.topbar a.active { color: #60a5fa; }
.brand { font-weight: 700; font-size: 1.05rem; letter-spacing: 0.02em; }
nav.topnav { display: flex; gap: 1.05rem; font-size: 0.9rem; flex-wrap: wrap; align-items: center; }
main.container { max-width: 1120px; margin: 1.5rem auto 3rem; padding: 0 1.25rem; }
.card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 1.15rem 1.3rem;
  margin-bottom: 1.15rem;
}
.grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(310px, 1fr)); gap: 1rem; }
.stats-row { display: flex; flex-wrap: wrap; gap: 0.75rem; margin: 0.75rem 0 1.1rem; }
.stat-pill {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 0.5rem 0.85rem;
  font-size: 0.88rem;
}
.stat-pill strong { display: block; font-size: 1.1rem; }
.badge {
  display: inline-block;
  padding: 0.14rem 0.5rem;
  border-radius: 999px;
  font-size: 0.75rem;
  font-weight: 600;
  text-transform: uppercase;
}
.badge-verified, .badge-pass { background: #d1fae5; color: #065f46; }
.badge-open { background: #dbeafe; color: #1e40af; }
.badge-claimed { background: #fef3c7; color: #92400e; }
.badge-verifying, .badge-running { background: #ede9fe; color: #5b21b6; }
.badge-queued { background: #e2e8f0; color: #334155; }
.badge-dead_end, .badge-fail { background: #fee2e2; color: #991b1b; }
.badge-disputed, .badge-error, .badge-insufficient_data { background: #ffedd5; color: #9a3412; }
.badge-specialty { background: #e0e7ff; color: #3730a3; margin-right: 0.25rem; }
.badge-diff-warmup { background: #dcfce7; color: #166534; }
.badge-diff-standard { background: #dbeafe; color: #1e40af; }
.badge-diff-hard { background: #fef3c7; color: #92400e; }
.badge-diff-frontier { background: #fae8ff; color: #86198f; }
.badge-category { background: #f1f5f9; color: #334155; border: 1px solid #cbd5e1; }
.badge-zero { background: #d1fae5; color: #065f46; }
.badge-bounty { background: #fef3c7; color: #92400e; border: 1px solid #f59e0b; text-decoration: none; }
a.badge-bounty:hover { background: #fde68a; color: #78350f; text-decoration: none; }
.filter-bar {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 1rem 1.15rem;
  margin-bottom: 1.15rem;
}
.search-row {
  display: flex;
  flex-wrap: wrap;
  gap: 0.55rem;
  align-items: center;
  margin-bottom: 0.75rem;
}
.search-input {
  flex: 1 1 240px;
  padding: 0.52rem 0.75rem;
  border: 1px solid #cbd5e1;
  border-radius: 7px;
  font-size: 0.92rem;
  color: var(--text);
  background: #ffffff;
}
.btn-filter {
  background: var(--accent);
  color: #ffffff;
  border: none;
  border-radius: 7px;
  padding: 0.54rem 1rem;
  font-size: 0.88rem;
  font-weight: 600;
  cursor: pointer;
  text-decoration: none;
  display: inline-flex;
  align-items: center;
  gap: 0.3rem;
}
.btn-filter:hover { background: #1d4ed8; text-decoration: none; color: #ffffff; }
.btn-claim {
  background: #059669;
  color: #ffffff;
  border-radius: 7px;
  padding: 0.36rem 0.78rem;
  font-size: 0.82rem;
  font-weight: 600;
  text-decoration: none;
  display: inline-flex;
  align-items: center;
  gap: 0.25rem;
}
.btn-claim:hover { background: #047857; text-decoration: none; color: #ffffff; }
.pill-group {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 0.4rem;
  margin-top: 0.45rem;
}
.pill-label {
  font-size: 0.75rem;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  color: var(--muted);
  margin-right: 0.25rem;
}
.pill {
  display: inline-flex;
  align-items: center;
  gap: 0.25rem;
  padding: 0.2rem 0.6rem;
  border-radius: 999px;
  font-size: 0.78rem;
  font-weight: 600;
  text-decoration: none;
  background: #f1f5f9;
  color: #334155;
  border: 1px solid #cbd5e1;
}
.pill:hover { border-color: var(--accent); color: var(--accent); text-decoration: none; }
.pill.active { background: #2563eb; color: #ffffff; border-color: #2563eb; }
.skill-tag {
  display: inline-block;
  padding: 0.1rem 0.45rem;
  border-radius: 5px;
  font-size: 0.74rem;
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  background: #f8fafc;
  color: #334155;
  border: 1px solid #e2e8f0;
  text-decoration: none;
}
.skill-tag:hover { border-color: var(--accent); color: var(--accent); text-decoration: none; }
.fork-cta {
  background: linear-gradient(135deg, #eff6ff 0%, #ecfdf5 100%);
  border: 1px solid #93c5fd;
  border-left: 4px solid #2563eb;
  border-radius: 10px;
  padding: 0.95rem 1.2rem;
  margin-bottom: 1.15rem;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 1rem;
  flex-wrap: wrap;
}
.run-strip {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(260px, 1fr));
  gap: 0.65rem;
}
.run-chip {
  display: block;
  background: #f8fafc;
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 0.65rem 0.8rem;
  text-decoration: none;
  color: var(--text);
}
.run-chip:hover { border-color: var(--accent); background: #eff6ff; text-decoration: none; }
.run-stepper {
  display: flex;
  align-items: center;
  gap: 0.5rem;
  flex-wrap: wrap;
  margin: 0.65rem 0 1rem;
}
.run-step {
  padding: 0.28rem 0.7rem;
  border-radius: 999px;
  font-size: 0.78rem;
  font-weight: 700;
  border: 1px solid var(--border);
  background: #f1f5f9;
  color: var(--muted);
}
.run-step.done { background: #d1fae5; border-color: #6ee7b7; color: #065f46; }
.run-step.active { background: #ede9fe; border-color: #a78bfa; color: #5b21b6; }
.run-step.failed { background: #fee2e2; border-color: #fca5a5; color: #991b1b; }
.run-step-arrow { color: var(--muted); font-weight: 700; }
.dag-svg-wrap { overflow-x: auto; padding: 0.5rem; background: #fff; border: 1px solid var(--border); border-radius: 8px; }
pre.code-block {
  background: var(--code-bg);
  color: var(--code-fg);
  padding: 1rem 1.15rem;
  border-radius: 8px;
  overflow-x: auto;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 0.86rem;
  line-height: 1.5;
}
.hl-kw { color: #93c5fd; font-weight: 600; }
.hl-tac { color: #c4b5fd; }
.hl-sym { color: #fbbf24; }
.hl-str { color: #86efac; }
.hl-num { color: #fda4af; }
.hl-cmt { color: #94a3b8; font-style: italic; }
.hl-err { color: #fca5a5; background: #7f1d1d; padding: 0 2px; border-radius: 3px; }
.math-block {
  font-family: "Cambria Math", "STIX Two Math", Georgia, serif;
  font-size: 1.05rem;
  background: #f1f5f9;
  border-left: 3px solid var(--accent);
  padding: 0.65rem 1rem;
  margin: 0.65rem 0;
  overflow-x: auto;
}
.math-inline {
  font-family: "Cambria Math", "STIX Two Math", Georgia, serif;
  background: #f1f5f9;
  padding: 0.05rem 0.25rem;
  border-radius: 3px;
}
table { width: 100%; border-collapse: collapse; font-size: 0.9rem; }
th, td { text-align: left; padding: 0.55rem 0.65rem; border-bottom: 1px solid var(--border); }
th { font-size: 0.8rem; text-transform: uppercase; color: var(--muted); letter-spacing: 0.03em; }
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.84rem; }
.muted { color: var(--muted); }
.breadcrumbs { font-size: 0.85rem; color: var(--muted); margin-bottom: 0.75rem; }
.breadcrumbs a { color: var(--accent); text-decoration: none; }
.receipt-card {
  background: linear-gradient(135deg, #f8fafc 0%, #eff6ff 100%);
  border: 2px solid #10b981;
  border-radius: 12px;
  padding: 1.25rem 1.4rem;
  margin-bottom: 1.25rem;
}
.receipt-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 0.75rem;
  flex-wrap: wrap;
  margin-bottom: 0.85rem;
}
.receipt-title {
  margin: 0;
  font-size: 1.08rem;
  color: #065f46;
  display: flex;
  align-items: center;
  gap: 0.5rem;
}
.receipt-badges { display: flex; flex-wrap: wrap; gap: 0.45rem; align-items: center; }
.badge-zero-lean { background: #059669; color: #ffffff; }
.badge-axioms { background: #e0f2fe; color: #075985; text-transform: none; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
.receipt-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(185px, 1fr));
  gap: 0.75rem;
  margin-bottom: 0.95rem;
}
.receipt-metric {
  background: #ffffff;
  border: 1px solid #cbd5e1;
  border-radius: 8px;
  padding: 0.6rem 0.8rem;
}
.receipt-metric .label {
  display: block;
  font-size: 0.74rem;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  color: var(--muted);
  margin-bottom: 0.2rem;
}
.receipt-metric .value {
  font-size: 0.94rem;
  font-weight: 700;
  color: var(--text);
  word-break: break-word;
}
.citation-hdr {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 0.5rem;
  margin: 0.35rem 0 0.25rem;
  font-size: 0.82rem;
  font-weight: 600;
  color: #334155;
}
.copy-btn {
  background: #0f172a;
  color: #f8fafc;
  border: 1px solid #334155;
  border-radius: 6px;
  padding: 0.22rem 0.65rem;
  font-size: 0.76rem;
  font-weight: 600;
  cursor: pointer;
}
.copy-btn:hover { background: #1e293b; }
pre.citation-block {
  background: #0b1220;
  color: #e2e8f0;
  padding: 0.75rem 0.95rem;
  border-radius: 8px;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 0.8rem;
  line-height: 1.45;
  margin: 0;
  white-space: pre-wrap;
  word-break: break-word;
  user-select: all;
}
.contextual-nudge {
  margin-top: 0.9rem;
  padding: 0.7rem 0.9rem;
  border-radius: 8px;
  border: 1px solid #cbd5e1;
  background: #f8fafc;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 0.75rem;
  flex-wrap: wrap;
  font-size: 0.86rem;
}
.contextual-nudge-actions {
  display: flex;
  gap: 0.5rem;
  flex-wrap: wrap;
  align-items: center;
}
.airlocked-help-box {
  background: linear-gradient(135deg, #f8fafc 0%, #eff6ff 100%);
  border: 1px solid #93c5fd;
  border-radius: 10px;
  padding: 1rem 1.2rem;
  margin-bottom: 1.15rem;
}
footer.foot { text-align: center; font-size: 0.82rem; color: var(--muted); padding: 1.5rem; }
`;

export interface ProofReceiptData {
  subjectKind: 'artifact' | 'node';
  title: string;
  id: string;
  workspaceSlug: string;
  workspaceTitle: string;
  canonicalUrl: string;
  environmentVersion: string;
  verifierVersion: string | null;
  hashLabel: string;
  hashValue: string;
  isLean: boolean;
  zeroLocalLean: boolean;
  compileTimeLabel: string;
  allowedAxioms: string[];
  usedAxioms?: string[];
  reuseCount: number;
  verifiedAt?: string | null;
  artifactLinkId?: string | null;
  artifactLinkHref?: string | null;
  isPrivate?: boolean;
  targetDeclaration?: string | null;
  relayHref?: string | null;
  downstreamNodeTitle?: string | null;
  patchHref?: string | null;
  githubPrUrl?: string | null;
  githubPrNumber?: number | null;
  githubPrStatus?: string | null;
}

export function formatDurationLabel(ms: number | null | undefined): string | null {
  if (typeof ms !== 'number' || !Number.isFinite(ms) || ms < 0) return null;
  if (ms < 1000) return `${Math.round(ms)} ms`;
  if (ms < 60_000) return `${(ms / 1000).toFixed(1)}s`;
  const mins = Math.floor(ms / 60_000);
  const remSec = ((ms % 60_000) / 1000).toFixed(1);
  return `${mins}m ${remSec}s`;
}

export function buildProofCitationSnippet(data: ProofReceiptData): string {
  const axiomsText =
    data.allowedAxioms.length > 0 ? `{${data.allowedAxioms.join(', ')}}` : 'deterministic sandbox';
  const badgeText = data.zeroLocalLean
    ? data.isLean
      ? 'Zero-Local-Lean Cloud Oracle'
      : 'Zero-Install Cloud Sandbox'
    : 'Isolated Verifier Replay';
  const declPart = data.targetDeclaration ? ` (${data.targetDeclaration})` : '';
  return [
    `Caisson Kernel-Verified Proof Receipt: "${data.title}"${declPart}`,
    `ID: ${data.id} | Workspace: ${data.workspaceSlug} | Env: ${data.environmentVersion}`,
    `Verification: ${data.compileTimeLabel} | Axioms: ${axiomsText} | Mode: ${badgeText} | Downstream Reuse: ${data.reuseCount}`,
    `${data.hashLabel}: ${data.hashValue.slice(0, 16)} | URL: ${data.canonicalUrl}`,
  ].join('\n');
}

export function renderProofReceiptCard(data: ProofReceiptData): string {
  const citation = buildProofCitationSnippet(data);
  const axiomsDisplay =
    data.allowedAxioms.length > 0 ? `{${data.allowedAxioms.join(', ')}}` : 'Deterministic Sandbox';
  const usedAxiomsNote =
    data.usedAxioms && data.usedAxioms.length > 0
      ? `<div class="muted" style="font-size:0.76rem;margin-top:0.2rem">Used: {${escapeHtml(data.usedAxioms.join(', '))}}</div>`
      : '';
  const modeBadge = data.zeroLocalLean
    ? data.isLean
      ? '<span class="badge badge-zero-lean">Zero-Local-Lean Cloud Oracle</span>'
      : '<span class="badge badge-zero-lean">Zero-Install Cloud Sandbox</span>'
    : '<span class="badge badge-verified">Isolated Kernel Replay</span>';

  const artifactAnchor =
    data.subjectKind === 'node' && data.artifactLinkId
      ? `<div style="font-size:0.78rem;margin-top:0.2rem"><a href="${escapeHtml(data.artifactLinkHref ?? `/explore/artifacts/${encodeURIComponent(data.artifactLinkId)}`)}" class="mono">${escapeHtml(data.artifactLinkId)}</a></div>`
      : '';

  const relayHref =
    data.relayHref ??
    (data.subjectKind === 'artifact'
      ? `/join/relay/new?artifact=${encodeURIComponent(data.id)}`
      : data.artifactLinkId
        ? `/join/relay/new?artifact=${encodeURIComponent(data.artifactLinkId)}`
        : `/join/relay/new?node=${encodeURIComponent(data.id)}`);

  const safePrUrl =
    data.githubPrUrl && /^https:\/\/[^\s"'<>]+$/i.test(data.githubPrUrl.trim())
      ? data.githubPrUrl.trim()
      : null;
  const prBadgeHtml = safePrUrl
    ? `<a class="pill" style="background:#0f172a;color:#f8fafc;border-color:#0f172a" href="${escapeHtml(safePrUrl)}" target="_blank" rel="noopener noreferrer">Draft PR${data.githubPrNumber ? ` #${data.githubPrNumber}` : ''} on GitHub ↗</a>`
    : '';
  const patchBtnHtml = data.patchHref
    ? `<a class="pill" style="background:#ffffff;color:#0f172a;border-color:#94a3b8" href="${escapeHtml(data.patchHref)}" download>Download .patch</a>`
    : '';

  const nudgeHtml = data.isPrivate
    ? patchBtnHtml || prBadgeHtml
      ? [
          '  <div class="contextual-nudge" data-nudge="private-proof-actions">',
          '    <div><strong>Private Airlocked Receipt:</strong> Visible only to authorized members of this workspace. Download the verified commit patch directly via authenticated export.</div>',
          '    <div class="contextual-nudge-actions">',
          patchBtnHtml ? `      ${patchBtnHtml}` : '',
          prBadgeHtml ? `      ${prBadgeHtml}` : '',
          '    </div>',
          '  </div>',
        ]
          .filter(Boolean)
          .join('\n')
      : ''
    : [
        '  <div class="contextual-nudge" data-nudge="proof-receipt-handoff">',
        `    <div><strong>Hand off a Warm Relay:</strong> Share this cached proof${data.downstreamNodeTitle ? ` into <em>${escapeHtml(data.downstreamNodeTitle)}</em>` : ''} so a teammate skips cold start and you earn cross-operator reuse credit.</div>`,
        '    <div class="contextual-nudge-actions">',
        patchBtnHtml ? `      ${patchBtnHtml}` : '',
        prBadgeHtml ? `      ${prBadgeHtml}` : '',
        `      <a class="btn-claim" href="${escapeHtml(relayHref)}">Create Warm Relay →</a>`,
        '      <a class="pill" href="/me#golden-invites">Gift 2× Quota (Golden Invite)</a>',
        '    </div>',
        '  </div>',
      ]
        .filter(Boolean)
        .join('\n');

  return [
    '<section class="receipt-card" aria-label="Kernel-Verified Proof Receipt">',
    '  <div class="receipt-header">',
    '    <h2 class="receipt-title">✓ Kernel-Verified Proof Receipt</h2>',
    '    <div class="receipt-badges">',
    `      ${modeBadge}`,
    `      <span class="badge badge-verified">Verified</span>`,
    `      <span class="badge badge-axioms">${escapeHtml(data.environmentVersion)}</span>`,
    safePrUrl
      ? `      <a class="badge badge-specialty" href="${escapeHtml(safePrUrl)}" target="_blank" rel="noopener noreferrer" style="text-decoration:none">GitHub Draft PR${data.githubPrNumber ? ` #${data.githubPrNumber}` : ''} ↗</a>`
      : '',
    '    </div>',
    '  </div>',
    '  <div class="receipt-grid">',
    '    <div class="receipt-metric">',
    '      <span class="label">Compile / Replay Time</span>',
    `      <span class="value">${escapeHtml(data.compileTimeLabel)}</span>`,
    '    </div>',
    '    <div class="receipt-metric">',
    '      <span class="label">Verified Axiom Allowlist</span>',
    `      <span class="value mono">${escapeHtml(axiomsDisplay)}</span>${usedAxiomsNote}`,
    '    </div>',
    '    <div class="receipt-metric">',
    '      <span class="label">Downstream Reuse</span>',
    `      <span class="value">${Number(data.reuseCount)} ${Number(data.reuseCount) === 1 ? 'citation' : 'citations'}</span>${artifactAnchor}`,
    '    </div>',
    '    <div class="receipt-metric">',
    `      <span class="label">${escapeHtml(data.hashLabel)}</span>`,
    `      <span class="value mono">${escapeHtml(data.hashValue.slice(0, 16))}…</span>`,
    data.verifierVersion
      ? `      <div class="muted mono" style="font-size:0.74rem;margin-top:0.15rem">${escapeHtml(data.verifierVersion)}</div>`
      : '',
    '    </div>',
    '  </div>',
    '  <div class="citation-hdr">',
    '    <span>Copyable Citation Snippet</span>',
    '    <button type="button" class="copy-btn" data-copy-target="proof-citation-snippet">Copy Citation</button>',
    '  </div>',
    `  <pre class="citation-block" id="proof-citation-snippet">${escapeHtml(citation)}</pre>`,
    nudgeHtml,
    '</section>',
  ].join('\n');
}

export interface OpenGraphMeta {
  title: string;
  description: string;
  url?: string;
  type?: string;
  siteName?: string;
}

export function renderPageShell(opts: {
  title: string;
  activeNav: 'workspaces' | 'tasks' | 'bounties' | 'pricing' | 'leaderboard' | 'contributor' | 'me';
  breadcrumbs?: Array<{ label: string; href?: string }>;
  mdAlternatePath?: string;
  atomFeedPath?: string;
  canonicalUrl?: string;
  openGraph?: OpenGraphMeta;
  jsonLd?: Record<string, unknown> | Array<Record<string, unknown>>;
  enableCopyScript?: boolean;
  autoRefreshSeconds?: number;
  noIndex?: boolean;
  brandSubtitle?: string;
  footerText?: string;
  bodyHtml: string;
}): string {
  const crumbsHtml = opts.breadcrumbs?.length
    ? `<div class="breadcrumbs">${opts.breadcrumbs
        .map((c) => (c.href ? `<a href="${escapeHtml(c.href)}">${escapeHtml(c.label)}</a>` : escapeHtml(c.label)))
        .join(' / ')}</div>`
    : '';

  const canonicalHref = opts.canonicalUrl ?? opts.openGraph?.url;
  const canonicalLink = canonicalHref
    ? `<link rel="canonical" href="${escapeHtml(canonicalHref)}">`
    : '';

  const altLink = opts.mdAlternatePath
    ? `<link rel="alternate" type="text/markdown" href="${escapeHtml(opts.mdAlternatePath)}">`
    : '';

  const atomLink = opts.atomFeedPath
    ? `<link rel="alternate" type="application/atom+xml" title="${escapeHtml(opts.title)} Activity Feed" href="${escapeHtml(opts.atomFeedPath)}">`
    : '';

  const jsonLdHtml = opts.jsonLd ? renderJsonLdScript(opts.jsonLd) : '';

  const ogTitle = opts.openGraph?.title ?? `${opts.title} — Caisson Explorer`;
  const ogDesc =
    opts.openGraph?.description ??
    'Public verifier-gated Problem DAGs, kernel-verified Lean 4 proofs, and artifact attribution trees on Caisson.';
  const ogType = opts.openGraph?.type ?? 'website';
  const ogSite = opts.openGraph?.siteName ?? 'Caisson';

  const ogTags = [
    `<meta name="description" content="${escapeHtml(ogDesc)}">`,
    `<meta property="og:site_name" content="${escapeHtml(ogSite)}">`,
    `<meta property="og:type" content="${escapeHtml(ogType)}">`,
    `<meta property="og:title" content="${escapeHtml(ogTitle)}">`,
    `<meta property="og:description" content="${escapeHtml(ogDesc)}">`,
    ...(canonicalHref ? [`<meta property="og:url" content="${escapeHtml(canonicalHref)}">`] : []),
    `<meta name="twitter:card" content="summary">`,
    `<meta name="twitter:title" content="${escapeHtml(ogTitle)}">`,
    `<meta name="twitter:description" content="${escapeHtml(ogDesc)}">`,
  ].join('\n');

  const copyScript = opts.enableCopyScript
    ? [
        '<script>',
        'document.addEventListener("click", function(e) {',
        '  var btn = e.target && e.target.closest ? e.target.closest("[data-copy-target]") : null;',
        '  if (!btn) return;',
        '  var el = document.getElementById(btn.getAttribute("data-copy-target"));',
        '  if (!el || !navigator.clipboard) return;',
        '  navigator.clipboard.writeText(el.textContent || "").then(function() {',
        '    var orig = btn.textContent; btn.textContent = "Copied!";',
        '    setTimeout(function() { btn.textContent = orig; }, 1400);',
        '  }).catch(function() {});',
        '});',
        '</script>',
      ].join('\n')
    : '';

  const refreshMeta =
    opts.autoRefreshSeconds && opts.autoRefreshSeconds > 0
      ? `<meta http-equiv="refresh" content="${Math.floor(opts.autoRefreshSeconds)}">`
      : '';
  const robotsMeta = opts.noIndex ? '<meta name="robots" content="noindex, nofollow">' : '';
  const brandSubtitle = opts.brandSubtitle ?? 'Explorer';
  const footerText =
    opts.footerText ??
    'Caisson Read-Only Explorer · Public workspaces &amp; verified artifacts only · Private airlocked workspaces are never exposed.';

  return [
    '<!doctype html>',
    '<html lang="en">',
    '<head>',
    '<meta charset="utf-8">',
    '<meta name="viewport" content="width=device-width, initial-scale=1">',
    robotsMeta,
    refreshMeta,
    `<title>${escapeHtml(opts.title)} — Caisson ${escapeHtml(brandSubtitle)}</title>`,
    canonicalLink,
    ogTags,
    altLink,
    atomLink,
    jsonLdHtml,
    `<style>${EXPLORER_CSS}</style>`,
    '</head>',
    '<body>',
    '<header class="topbar">',
    `  <div class="brand"><a href="/">CAISSON</a> <span class="muted" style="font-size:0.78rem;color:#94a3b8">${escapeHtml(brandSubtitle)}</span></div>`,
    '  <nav class="topnav">',
    '    <a href="/">Home</a>',
    `    <a href="/explore" class="${opts.activeNav === 'workspaces' ? 'active' : ''}">Workspaces</a>`,
    `    <a href="/explore/tasks" class="${opts.activeNav === 'tasks' ? 'active' : ''}">Open Tasks</a>`,
    `    <a href="/bounties" class="${opts.activeNav === 'bounties' ? 'active' : ''}">Bounties</a>`,
    '    <a href="/new">Launch Workspace</a>',
    `    <a href="/explore/leaderboard" class="${opts.activeNav === 'leaderboard' ? 'active' : ''}">Leaderboard</a>`,
    `    <a href="/pricing" class="${opts.activeNav === 'pricing' ? 'active' : ''}">Pricing</a>`,
    `    <a href="/me" class="${opts.activeNav === 'me' ? 'active' : ''}">My Hub</a>`,
    '    <a href="/docs/quickstart.md">Docs</a>',
    '    <a href="/start" style="color:#93c5fd;font-weight:700">Get API Key</a>',
    '  </nav>',
    '</header>',
    '<main class="container">',
    crumbsHtml,
    opts.bodyHtml,
    '</main>',
    `<footer class="foot">${footerText}</footer>`,
    copyScript,
    '</body>',
    '</html>',
    '',
  ].join('\n');
}
