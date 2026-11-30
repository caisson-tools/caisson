// src/web/explorer/renderers.ts
// Lightweight XSS-safe HTML shell, Lean 4 syntax highlighter, LaTeX math prose formatter,
// and SVG Artifact Attribution Tree renderer (Epic 3 / E3-5).

import type { ArtifactLineageResult } from '../../memo/artifactIndex.js';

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
      const href = `/explore/artifacts/${encodeURIComponent(id)}`;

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
nav.topnav { display: flex; gap: 1.25rem; font-size: 0.92rem; }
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
.badge-verifying { background: #ede9fe; color: #5b21b6; }
.badge-dead_end, .badge-fail { background: #fee2e2; color: #991b1b; }
.badge-disputed, .badge-insufficient_data { background: #ffedd5; color: #9a3412; }
.badge-specialty { background: #e0e7ff; color: #3730a3; margin-right: 0.25rem; }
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
footer.foot { text-align: center; font-size: 0.82rem; color: var(--muted); padding: 1.5rem; }
`;

export function renderPageShell(opts: {
  title: string;
  activeNav: 'workspaces' | 'leaderboard';
  breadcrumbs?: Array<{ label: string; href?: string }>;
  mdAlternatePath?: string;
  bodyHtml: string;
}): string {
  const crumbsHtml = opts.breadcrumbs?.length
    ? `<div class="breadcrumbs">${opts.breadcrumbs
        .map((c) => (c.href ? `<a href="${escapeHtml(c.href)}">${escapeHtml(c.label)}</a>` : escapeHtml(c.label)))
        .join(' / ')}</div>`
    : '';

  const altLink = opts.mdAlternatePath
    ? `<link rel="alternate" type="text/markdown" href="${escapeHtml(opts.mdAlternatePath)}">`
    : '';

  return [
    '<!doctype html>',
    '<html lang="en">',
    '<head>',
    '<meta charset="utf-8">',
    '<meta name="viewport" content="width=device-width, initial-scale=1">',
    `<title>${escapeHtml(opts.title)} — Caisson Explorer</title>`,
    altLink,
    `<style>${EXPLORER_CSS}</style>`,
    '</head>',
    '<body>',
    '<header class="topbar">',
    '  <div class="brand"><a href="/">CAISSON</a> <span class="muted" style="font-size:0.78rem;color:#94a3b8">Explorer</span></div>',
    '  <nav class="topnav">',
    '    <a href="/">Home</a>',
    `    <a href="/explore" class="${opts.activeNav === 'workspaces' ? 'active' : ''}">Workspaces</a>`,
    `    <a href="/explore/leaderboard" class="${opts.activeNav === 'leaderboard' ? 'active' : ''}">Sprint Leaderboard</a>`,
    '    <a href="/docs/quickstart.md">Docs</a>',
    '    <a href="/llms.txt">llms.txt</a>',
    '    <a href="/start" style="color:#93c5fd;font-weight:700">Get API Key</a>',
    '  </nav>',
    '</header>',
    '<main class="container">',
    crumbsHtml,
    opts.bodyHtml,
    '</main>',
    '<footer class="foot">Caisson Read-Only Explorer · Public workspaces &amp; verified artifacts only · Private airlocked workspaces are never exposed.</footer>',
    '</body>',
    '</html>',
    '',
  ].join('\n');
}
