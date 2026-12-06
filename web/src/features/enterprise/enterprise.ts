import type { AggregateEntry, L3Edge, L3Graph, L3Node } from '../../api/enterprise.types';
import { pct } from '../intelligence/intelligence';

export { pct };
export { redactHw } from '../intelligence/intelligence';

/** Most graph nodes drawn at once (top by betweenness); the rest stay in the tables. */
export const MAX_GRAPH_NODES = 500;

export interface CappedGraph {
  nodes: L3Node[];
  edges: L3Edge[];
  capped: boolean;
  total: number;
}

/** Keeps the observer and the highest-betweenness nodes (articulation points win ties), plus edges between kept nodes. */
export function capGraph(g: L3Graph, max = MAX_GRAPH_NODES): CappedGraph {
  const total = g.nodes.length;
  if (total <= max) return { nodes: g.nodes, edges: g.edges, capped: false, total };
  const rank = (n: L3Node) => (n.kind === 'observer' ? Infinity : (n.betweenness ?? 0) + (n.articulation ? 1e-9 : 0));
  const nodes = [...g.nodes].sort((a, b) => rank(b) - rank(a)).slice(0, max);
  const keep = new Set(nodes.map((n) => n.id));
  return { nodes, edges: g.edges.filter((e) => keep.has(e.from) && keep.has(e.to)), capped: true, total };
}

export interface Pos {
  x: number;
  y: number;
}

/** Layered layout: columns by hop distance from the observer (BFS), rows spread evenly. Linear time. */
export function layerLayout(nodes: L3Node[], edges: L3Edge[], width: number, height: number): Map<string, Pos> {
  const adj = new Map<string, string[]>();
  for (const n of nodes) adj.set(n.id, []);
  for (const e of edges) {
    adj.get(e.from)?.push(e.to);
    adj.get(e.to)?.push(e.from);
  }
  const depth = new Map<string, number>();
  const roots = nodes.filter((n) => n.kind === 'observer');
  const first = nodes[0];
  if (roots.length === 0 && first) roots.push(first);
  const queue: string[] = [];
  for (const r of roots) {
    depth.set(r.id, 0);
    queue.push(r.id);
  }
  for (let i = 0; i < queue.length; i++) {
    const id = queue[i]!;
    for (const nb of adj.get(id) ?? []) {
      if (!depth.has(nb)) {
        depth.set(nb, (depth.get(id) ?? 0) + 1);
        queue.push(nb);
      }
    }
  }
  const maxDepth = Math.max(0, ...depth.values());
  const layers = new Map<number, string[]>();
  for (const n of nodes) {
    const d = depth.get(n.id) ?? maxDepth + 1;
    (layers.get(d) ?? layers.set(d, []).get(d)!).push(n.id);
  }
  const cols = Math.max(1, Math.max(...layers.keys()));
  const pos = new Map<string, Pos>();
  for (const [d, ids] of layers) {
    ids.forEach((id, i) => {
      pos.set(id, { x: 30 + (d / cols) * (width - 60), y: 20 + ((i + 0.5) / ids.length) * (height - 40) });
    });
  }
  return pos;
}

export function nodeRadius(betweenness: number | null, max: number): number {
  if (!betweenness || max <= 0) return 3;
  return 3 + 9 * Math.sqrt(betweenness / max);
}

/** Children of `parent` in the flat aggregation tree. */
export function childrenOf(tree: AggregateEntry[], parent: string | null): AggregateEntry[] {
  return tree.filter((e) => e.parent === parent);
}

export function rolesText(roles: Record<string, number>): string {
  const parts = Object.entries(roles).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
  return parts.map(([r, n]) => `${r} ${n}`).join(', ');
}

export const METHOD_LABELS: Record<string, string> = {
  trace_net: 'TraceNET',
  point_to_point: 'point-to-point',
  contiguous_hosts: 'contiguous hosts',
  name_hint: 'name hint',
  ip_id_monotonic: 'IP-ID monotonic',
  common_source: 'common source',
  point_to_point_mate: 'p2p mate',
  name_match: 'name match',
};

export const COUNTER_LABELS: Record<string, string> = {
  shared_monotonic: 'shared monotonic (aliasable)',
  per_interface: 'per-interface',
  random: 'random',
  zero: 'always zero',
  unknown: 'unknown',
};

export const PROBE_NOTE =
  'Needs the owner’s Probe-tier authorization for an enterprise network. It probes only inside that authorization’s scope, and the server refuses targets outside it.';
export const PHASE_LABELS: Record<string, string> = {
  planning: 'planning',
  tracing: 'tracing',
  subnets: 'inferring subnets',
  aliases: 'resolving aliases',
  hints: 'gathering name hints',
  graph: 'building graph',
  done: 'done',
};
