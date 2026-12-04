// src/web/explorer/dagLayout.ts
// Deterministic layered DAG layout engine & server-rendered SVG visualizer (Epic 3 / E3-5).

export interface DagNodeInput {
  id: string;
  title: string;
  type: string;
  status: string;
}

export interface DagEdgeInput {
  parent_node_id: string;
  child_node_id: string;
  edge_type: string;
}

export interface PositionedDagNode extends DagNodeInput {
  layer: number;
  column: number;
  x: number;
  y: number;
  width: number;
  height: number;
}

export interface PositionedDagEdge extends DagEdgeInput {
  x1: number;
  y1: number;
  x2: number;
  y2: number;
  pathD: string;
}

export interface DagLayoutResult {
  width: number;
  height: number;
  nodes: PositionedDagNode[];
  edges: PositionedDagEdge[];
}

const NODE_W = 216;
const NODE_H = 68;
const H_GAP = 40;
const V_GAP = 64;
const PAD_X = 32;
const PAD_Y = 32;

const STATUS_COLORS: Record<string, { fill: string; stroke: string; badge: string; text: string }> = {
  verified: { fill: '#ecfdf5', stroke: '#10b981', badge: '#047857', text: '#064e3b' },
  open: { fill: '#eff6ff', stroke: '#3b82f6', badge: '#1d4ed8', text: '#1e3a8a' },
  claimed: { fill: '#fffbeb', stroke: '#f59e0b', badge: '#b45309', text: '#78350f' },
  verifying: { fill: '#f5f3ff', stroke: '#8b5cf6', badge: '#6d28d9', text: '#4c1d95' },
  dead_end: { fill: '#fef2f2', stroke: '#ef4444', badge: '#b91c1c', text: '#7f1d1d' },
  disputed: { fill: '#fff7ed', stroke: '#f97316', badge: '#c2410c', text: '#7c2d12' },
};

const EDGE_COLORS: Record<string, { stroke: string; dash?: string }> = {
  depends_on: { stroke: '#64748b' },
  blocks: { stroke: '#dc2626', dash: '6 3' },
  audits: { stroke: '#7c3aed', dash: '3 3' },
  refutes: { stroke: '#ea580c', dash: '8 4' },
};

function escapeXml(s: string): string {
  return s
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function truncateLabel(s: string, maxLen: number): string {
  return s.length <= maxLen ? s : `${s.slice(0, maxLen - 1)}…`;
}

/**
 * Computes deterministic top-to-bottom layered DAG coordinates using longest-path rank assignment.
 * Resilient to disconnected subgraphs and defensive against unexpected cycles.
 */
export function computeDagLayout(
  rawNodes: DagNodeInput[],
  rawEdges: DagEdgeInput[],
): DagLayoutResult {
  const nodes = [...rawNodes].sort((a, b) => a.id.localeCompare(b.id));
  const nodeIds = new Set(nodes.map((n) => n.id));
  const edges = rawEdges.filter(
    (e) => nodeIds.has(e.parent_node_id) && nodeIds.has(e.child_node_id) && e.parent_node_id !== e.child_node_id,
  );

  const parents = new Map<string, string[]>();
  const children = new Map<string, string[]>();
  const inDegree = new Map<string, number>();

  for (const n of nodes) {
    parents.set(n.id, []);
    children.set(n.id, []);
    inDegree.set(n.id, 0);
  }
  for (const e of edges) {
    parents.get(e.child_node_id)!.push(e.parent_node_id);
    children.get(e.parent_node_id)!.push(e.child_node_id);
    inDegree.set(e.child_node_id, (inDegree.get(e.child_node_id) ?? 0) + 1);
  }

  // Kahn topological traversal to assign longest-path layers
  const layerOf = new Map<string, number>();
  const queue: string[] = [];
  for (const n of nodes) {
    if ((inDegree.get(n.id) ?? 0) === 0) {
      layerOf.set(n.id, 0);
      queue.push(n.id);
    }
  }

  const visited = new Set<string>();
  while (queue.length > 0) {
    const curr = queue.shift()!;
    visited.add(curr);
    const currLayer = layerOf.get(curr) ?? 0;
    for (const childId of children.get(curr) ?? []) {
      const nextLayer = Math.max(layerOf.get(childId) ?? 0, currLayer + 1);
      layerOf.set(childId, nextLayer);
      const deg = (inDegree.get(childId) ?? 1) - 1;
      inDegree.set(childId, deg);
      if (deg <= 0 && !visited.has(childId)) {
        queue.push(childId);
      }
    }
  }

  // Fallback for any unvisited nodes (defensive cycle guard)
  for (const n of nodes) {
    if (!layerOf.has(n.id)) layerOf.set(n.id, 0);
  }

  const byLayer = new Map<number, DagNodeInput[]>();
  let maxLayer = 0;
  for (const n of nodes) {
    const l = layerOf.get(n.id) ?? 0;
    maxLayer = Math.max(maxLayer, l);
    const bucket = byLayer.get(l) ?? [];
    bucket.push(n);
    byLayer.set(l, bucket);
  }

  let maxCols = 1;
  for (const bucket of byLayer.values()) {
    maxCols = Math.max(maxCols, bucket.length);
  }

  const totalWidth = Math.max(480, PAD_X * 2 + maxCols * NODE_W + Math.max(0, maxCols - 1) * H_GAP);
  const totalHeight = Math.max(
    160,
    PAD_Y * 2 + (maxLayer + 1) * NODE_H + Math.max(0, maxLayer) * V_GAP,
  );

  const positionedNodes: PositionedDagNode[] = [];
  const posById = new Map<string, PositionedDagNode>();

  for (let layer = 0; layer <= maxLayer; layer++) {
    const bucket = byLayer.get(layer) ?? [];
    const rowWidth = bucket.length * NODE_W + Math.max(0, bucket.length - 1) * H_GAP;
    const startX = Math.max(PAD_X, Math.round((totalWidth - rowWidth) / 2));
    const y = PAD_Y + layer * (NODE_H + V_GAP);

    bucket.forEach((n, col) => {
      const x = startX + col * (NODE_W + H_GAP);
      const positioned: PositionedDagNode = {
        ...n,
        layer,
        column: col,
        x,
        y,
        width: NODE_W,
        height: NODE_H,
      };
      positionedNodes.push(positioned);
      posById.set(n.id, positioned);
    });
  }

  const positionedEdges: PositionedDagEdge[] = [];
  for (const e of edges) {
    const src = posById.get(e.parent_node_id);
    const dst = posById.get(e.child_node_id);
    if (!src || !dst) continue;
    const x1 = Math.round(src.x + src.width / 2);
    const y1 = src.y + src.height;
    const x2 = Math.round(dst.x + dst.width / 2);
    const y2 = dst.y;
    const midY = Math.round((y1 + y2) / 2);
    const pathD = `M ${x1} ${y1} C ${x1} ${midY}, ${x2} ${midY}, ${x2} ${y2}`;
    positionedEdges.push({ ...e, x1, y1, x2, y2, pathD });
  }

  return {
    width: totalWidth,
    height: totalHeight,
    nodes: positionedNodes,
    edges: positionedEdges,
  };
}

/**
 * Renders a clickable inline SVG DAG with status pills and typed edge markers.
 */
export function renderDagSvg(
  layout: DagLayoutResult,
  workspaceSlug: string,
  opts?: { nodeHrefBuilder?: (nodeId: string) => string },
): string {
  if (layout.nodes.length === 0) {
    return '<div class="empty-state">No DAG nodes registered in this workspace yet.</div>';
  }

  const edgePaths = layout.edges.map((e) => {
    const style = EDGE_COLORS[e.edge_type] ?? EDGE_COLORS.depends_on;
    const dashAttr = style.dash ? ` stroke-dasharray="${style.dash}"` : '';
    return `<path d="${e.pathD}" fill="none" stroke="${style.stroke}" stroke-width="1.75"${dashAttr} marker-end="url(#arrow-${escapeXml(e.edge_type)})"><title>${escapeXml(`${e.parent_node_id} --${e.edge_type}--> ${e.child_node_id}`)}</title></path>`;
  });

  const nodeCards = layout.nodes.map((n) => {
    const palette = STATUS_COLORS[n.status] ?? STATUS_COLORS.open;
    const href = opts?.nodeHrefBuilder
      ? opts.nodeHrefBuilder(n.id)
      : `/explore/w/${encodeURIComponent(workspaceSlug)}/nodes/${encodeURIComponent(n.id)}`;
    return [
      `<a href="${href}" class="dag-node-link">`,
      `  <g transform="translate(${n.x}, ${n.y})">`,
      `    <rect width="${n.width}" height="${n.height}" rx="8" ry="8" fill="${palette.fill}" stroke="${palette.stroke}" stroke-width="1.75" />`,
      `    <text x="12" y="22" font-size="12" font-weight="600" fill="${palette.text}" font-family="ui-sans-serif, system-ui, sans-serif">${escapeXml(truncateLabel(n.title, 26))}</text>`,
      `    <text x="12" y="40" font-size="10.5" fill="#475569" font-family="ui-monospace, SFMono-Regular, monospace">${escapeXml(truncateLabel(n.id, 28))}</text>`,
      `    <rect x="12" y="47" width="68" height="15" rx="4" fill="${palette.badge}" />`,
      `    <text x="46" y="58" text-anchor="middle" font-size="9.5" font-weight="600" fill="#ffffff" font-family="ui-sans-serif, system-ui, sans-serif">${escapeXml(n.status.toUpperCase())}</text>`,
      `    <text x="${n.width - 10}" y="58" text-anchor="end" font-size="10" fill="#334155" font-family="ui-sans-serif, system-ui, sans-serif">${escapeXml(truncateLabel(n.type, 16))}</text>`,
      `  </g>`,
      `</a>`,
    ].join('\n');
  });

  const markers = Object.entries(EDGE_COLORS)
    .map(
      ([kind, style]) =>
        `<marker id="arrow-${escapeXml(kind)}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="${style.stroke}" /></marker>`,
    )
    .join('\n');

  return [
    `<div class="dag-svg-wrap">`,
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${layout.width} ${layout.height}" width="${layout.width}" height="${layout.height}" role="img" aria-label="Workspace Problem DAG">`,
    `<defs>${markers}</defs>`,
    `<g class="dag-edges">${edgePaths.join('\n')}</g>`,
    `<g class="dag-nodes">${nodeCards.join('\n')}</g>`,
    `</svg>`,
    `</div>`,
  ].join('\n');
}
