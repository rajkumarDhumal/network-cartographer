import type {
  HypothesisEdge,
  HypothesisNode,
  Intrusiveness,
  LinkDecision,
  Medium,
  Recommendation,
  TopologyHypothesis,
} from '../../api/types';

export const NO_MERGE_NOTE = 'Proposals only — devices are never merged automatically.';
export const EQUIVALENCE_HEADING = "Can't be told apart from here";

export const INTRUSIVENESS_LABEL: Record<Intrusiveness, string> = {
  passive: 'Passive',
  light: 'Light probing',
  active: 'Active',
  manual: 'Owner action',
};

export const INTRUSIVENESS_CLASS: Record<Intrusiveness, string> = {
  passive: 'tag tag-ok',
  light: 'tag tag-info',
  active: 'tag tag-warn',
  manual: 'tag tag-owner',
};

export const MEDIUM_LABEL: Record<Medium, string> = {
  wired: 'Wired',
  wireless: 'Wireless',
  unknown: 'Undecided',
};

export const DECISION_LABEL: Record<LinkDecision, string> = {
  link: 'Likely same device',
  possible: 'Possibly same device',
  non_link: 'Probably different',
};

export const NODE_KIND_LABEL: Record<string, string> = {
  internet: 'Internet',
  isp_nat: 'ISP NAT',
  router: 'Router',
  access_point: 'Access point',
  switch: 'Switch',
  observer: 'This computer',
  device: 'Device',
  unseen: 'Unseen devices',
};

export const pct = (p: number) => `${Math.round(p * 100)}%`;

export function bits(v: number): string {
  return v.toLocaleString(undefined, { minimumFractionDigits: 2, maximumFractionDigits: 2 });
}

export function num(v: number, digits = 2): string {
  return Number.isFinite(v) ? v.toLocaleString(undefined, { maximumFractionDigits: digits }) : '—';
}

export function seconds(s: number): string {
  return s < 60 ? `${num(s, 1)} s` : `${num(s / 60, 1)} min`;
}

const MAC_RE = /\b([0-9a-f]{2})[:-]([0-9a-f]{2})[:-]([0-9a-f]{2})((?:[:-][0-9a-f]{2}){1,3})\b/gi;

/**
 * Redacts hardware addresses (and 4–6-octet BSSID-style prefixes) to their first three octets, also inside free
 * text: "AA:BB:CC:DD:EE:FF" → "aa:bb:cc:xx:xx:xx". Full MACs/BSSIDs are never shown.
 */
export function redactHw(text: string): string {
  return text.replace(MAC_RE, (_m, a: string, b: string, c: string, rest: string) => {
    const n = rest.split(/[:-]/).length - 1;
    return [a, b, c].map((x) => x.toLowerCase()).join(':') + ':xx'.repeat(n);
  });
}

/** BSSID → first three octets only. */
export function redactBssid(bssid: string): string {
  return redactHw(bssid);
}

/** Highest gain per cost first; ties by expected gain. */
export function sortRecommendations(recs: Recommendation[]): Recommendation[] {
  return [...recs].sort((a, b) => b.gain_per_cost - a.gain_per_cost || b.expected_gain_bits - a.expected_gain_bits);
}

/** Diagram layer per node kind: internet → isp_nat → router → access_point/switch → devices. */
export function layerOf(kind: string): number {
  switch (kind) {
    case 'internet':
      return 0;
    case 'isp_nat':
      return 1;
    case 'router':
      return 2;
    case 'access_point':
    case 'switch':
      return 3;
    default:
      return 4;
  }
}

export interface PlacedNode extends HypothesisNode {
  x: number;
  y: number;
}

export interface Layout {
  width: number;
  height: number;
  nodes: PlacedNode[];
  edges: { edge: HypothesisEdge; from: PlacedNode; to: PlacedNode }[];
}

export const NODE_W = 116;
export const NODE_H = 36;
const COL_W = 132;
const ROW_H = 76;
const PAD = 12;

/** Simple layered layout: one row per used layer, nodes spread evenly and centred. */
export function layoutHypothesis(h: Pick<TopologyHypothesis, 'nodes' | 'edges'>): Layout {
  const byLayer = new Map<number, HypothesisNode[]>();
  for (const n of h.nodes) {
    const l = layerOf(n.kind);
    byLayer.set(l, [...(byLayer.get(l) ?? []), n]);
  }
  const layers = [...byLayer.keys()].sort((a, b) => a - b);
  const widest = Math.max(1, ...[...byLayer.values()].map((ns) => ns.length));
  const width = Math.max(360, widest * COL_W + PAD * 2);
  const placed: PlacedNode[] = [];
  layers.forEach((l, row) => {
    const ns = byLayer.get(l) ?? [];
    const span = ns.length * COL_W;
    const x0 = (width - span) / 2 + (COL_W - NODE_W) / 2;
    ns.forEach((n, i) => placed.push({ ...n, x: x0 + i * COL_W, y: PAD + row * ROW_H }));
  });
  const byKey = new Map(placed.map((n) => [n.key, n]));
  const edges = h.edges.flatMap((edge) => {
    const from = byKey.get(edge.src);
    const to = byKey.get(edge.dst);
    return from && to ? [{ edge, from, to }] : [];
  });
  return { width, height: PAD * 2 + Math.max(0, layers.length - 1) * ROW_H + NODE_H, nodes: placed, edges };
}

/** Node keys only in `a` vs only in `b`, by key (labels for display). */
export function diffNodes(a: TopologyHypothesis, b: TopologyHypothesis): { onlyA: HypothesisNode[]; onlyB: HypothesisNode[] } {
  const ka = new Set(a.nodes.map((n) => n.key));
  const kb = new Set(b.nodes.map((n) => n.key));
  return { onlyA: a.nodes.filter((n) => !kb.has(n.key)), onlyB: b.nodes.filter((n) => !ka.has(n.key)) };
}

/** Features shown first in the wired-vs-wireless table. */
export const KEY_FEATURES = ['excess_min_ms', 'excess_iqr_ms', 'spike_rate', 'loss_rate'];

export function keyFeatures(features: Record<string, number>, max = 4): [string, number][] {
  const entries = Object.entries(features);
  const known = KEY_FEATURES.flatMap((k) => (k in features ? [[k, features[k]!] as [string, number]] : []));
  const rest = entries.filter(([k]) => !KEY_FEATURES.includes(k));
  return [...known, ...rest].slice(0, max);
}
