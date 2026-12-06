// Pure GraphView → cytoscape element conversion and filters. No cytoscape runtime import.
import type { ElementDefinition } from 'cytoscape';
import type { GraphEdge, GraphNode, GraphView, NodeKind } from '../../api/types';
import {
  ANONYMOUS_HOP_TOOLTIP,
  ARTICULATION_TOOLTIP,
  edgeStyle,
  isAnonymousHop,
  kindSpec,
  nodeStyle,
} from './style';
import { redactHw } from '../intelligence/intelligence';

/** At or above this many elements (nodes + edges): labels off by default, viewport texturing on. */
export const LARGE_GRAPH_ELEMENTS = 1500;

export interface ElementOptions {
  /** Hide non-observed nodes/edges whose confidence is below this ("hide below X"). */
  minConfidence: number;
  /** Show member_of_subnet edges. */
  showMembership: boolean;
}

export const DEFAULT_ELEMENT_OPTIONS: ElementOptions = { minConfidence: 0, showMembership: false };

export interface FilteredView {
  nodes: GraphNode[];
  edges: GraphEdge[];
  hiddenNodes: number;
  hiddenEdges: number;
}

/** Does any node use a compound (subnet) parent that exists in the view? */
export function usesCompoundParents(view: Pick<GraphView, 'nodes'>): boolean {
  const ids = new Set(view.nodes.map((n) => n.id));
  return view.nodes.some((n) => n.parent !== null && ids.has(n.parent));
}

/** Membership edges are redundant with compound parents, so default off when those are used. */
export function defaultShowMembership(view: Pick<GraphView, 'nodes'>): boolean {
  return !usesCompoundParents(view);
}

export function isLargeGraph(view: Pick<GraphView, 'nodes' | 'edges'>): boolean {
  return view.nodes.length + view.edges.length >= LARGE_GRAPH_ELEMENTS;
}

/**
 * Confidence filter: observed facts are measurements and always kept; everything else
 * below `min` is hidden. Edges whose endpoint was hidden (dangling) are dropped too.
 */
function passesConfidence(x: { epistemic: string; confidence: number }, min: number): boolean {
  if (min <= 0 || x.epistemic === 'observed') return true;
  return x.confidence >= min;
}

export function filterView(view: GraphView, opts: ElementOptions): FilteredView {
  const nodes = view.nodes.filter((n) => passesConfidence(n, opts.minConfidence));
  const ids = new Set(nodes.map((n) => n.id));
  const edges = view.edges.filter(
    (e) =>
      ids.has(e.source) &&
      ids.has(e.target) &&
      passesConfidence(e, opts.minConfidence) &&
      (opts.showMembership || e.kind !== 'member_of_subnet'),
  );
  // Re-home children whose compound parent was hidden.
  const rehomed = nodes.map((n) => (n.parent !== null && !ids.has(n.parent) ? { ...n, parent: null } : n));
  return {
    nodes: rehomed,
    edges,
    hiddenNodes: view.nodes.length - nodes.length,
    hiddenEdges: view.edges.length - edges.length,
  };
}

function pairKey(a: string, b: string): string {
  return a < b ? `${a}\u0000${b}` : `${b}\u0000${a}`;
}

export function displayLabel(n: Pick<GraphNode, 'kind' | 'label'>): string {
  // Labels may carry MACs/BSSIDs (e.g. access points): the map is a shareable view, so redact them.
  if (n.kind === 'observer') return n.label && n.label !== 'You' ? `You (${redactHw(n.label)})` : 'You';
  return n.label ? redactHw(n.label) : kindSpec(n.kind).label;
}

/** Converts a (filtered) view into cytoscape element definitions with precomputed visuals. */
export function toElements(view: GraphView, opts: ElementOptions = DEFAULT_ELEMENT_OPTIONS): ElementDefinition[] {
  const { nodes, edges } = filterView(view, opts);
  const articulation = new Set(view.stats.articulation_points);
  const bridges = new Set(view.stats.bridges.map(([a, b]) => pairKey(a, b)));
  const out: ElementDefinition[] = [];

  for (const n of nodes) {
    const isArt = articulation.has(n.id) || n.metrics?.articulation === true;
    const v = nodeStyle(n, isArt);
    const label = displayLabel(n);
    const anonymous = isAnonymousHop(n);
    const classes = [`kind-${n.kind}`, `epi-${n.epistemic}`];
    if (isArt) classes.push('articulation');
    if (anonymous) classes.push('anonymous-hop');
    out.push({
      group: 'nodes',
      data: {
        id: n.id,
        ...(n.parent !== null ? { parent: n.parent } : {}),
        label,
        kind: n.kind,
        epistemic: n.epistemic,
        confidence: n.confidence,
        tooltip: isArt
          ? `${label}: ${ARTICULATION_TOOLTIP}`
          : anonymous
            ? ANONYMOUS_HOP_TOOLTIP
            : `${label} (${kindSpec(n.kind).label})`,
        ...v,
      },
      classes: classes.join(' '),
    });
  }

  for (const e of edges) {
    const isBridge = bridges.has(pairKey(e.source, e.target));
    const v = edgeStyle(e, isBridge);
    const classes = [`kind-${e.kind}`, `epi-${e.epistemic}`];
    if (e.directed) classes.push('directed');
    if (isBridge) classes.push('bridge');
    out.push({
      group: 'edges',
      data: {
        id: e.id,
        source: e.source,
        target: e.target,
        label: e.label ? redactHw(e.label) : '',
        kind: e.kind,
        epistemic: e.epistemic,
        confidence: e.confidence,
        lineStyle: v.lineStyle,
        color: v.color,
        width: v.width,
        opacity: v.opacity,
      },
      classes: classes.join(' '),
    });
  }
  return out;
}

/** Hierarchy rank: internet → upstream hops → gateway → subnet/AP → devices → services. */
export const KIND_RANK: Record<NodeKind, number> = {
  internet: 0,
  hop: 1,
  gateway: 2,
  dns_resolver: 2,
  observer: 3,
  access_point: 3,
  subnet: 3,
  device: 4,
  service: 5,
};

export const LAYOUT_HELPER_CLASS = 'layout-helper';

/**
 * Hidden edges used only by the dagre layout: one per visible edge, oriented from the lower
 * rank to the higher rank so the hierarchy reads top→bottom whatever the semantic direction.
 * Edges between a node and its own compound parent are skipped (dagre cannot rank them).
 */
export function hierarchyEdges(elements: ElementDefinition[]): ElementDefinition[] {
  const nodes = new Map<string, { kind: NodeKind; parent?: string }>();
  for (const el of elements) {
    if (el.group === 'nodes') {
      nodes.set(String(el.data.id), {
        kind: el.data.kind as NodeKind,
        parent: el.data.parent as string | undefined,
      });
    }
  }
  const isAncestor = (a: string, b: string): boolean => {
    let p = nodes.get(b)?.parent;
    while (p !== undefined) {
      if (p === a) return true;
      p = nodes.get(p)?.parent;
    }
    return false;
  };
  const out: ElementDefinition[] = [];
  for (const el of elements) {
    if (el.group !== 'edges') continue;
    const s = String(el.data.source);
    const t = String(el.data.target);
    const sn = nodes.get(s);
    const tn = nodes.get(t);
    if (!sn || !tn || s === t || isAncestor(s, t) || isAncestor(t, s)) continue;
    const flip = (KIND_RANK[sn.kind] ?? 4) > (KIND_RANK[tn.kind] ?? 4);
    out.push({
      group: 'edges',
      data: { id: `${LAYOUT_HELPER_CLASS}:${String(el.data.id)}`, source: flip ? t : s, target: flip ? s : t },
      classes: LAYOUT_HELPER_CLASS,
    });
  }
  return out;
}
