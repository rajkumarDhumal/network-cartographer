// Pure visual mapping for the Network Map (plan §3.1 epistemic encoding, §10.2 kinds).
// No cytoscape runtime import here: everything is unit-testable without a canvas.
import type { EdgeKind, Epistemic, GraphEdge, GraphNode, NodeKind } from '../../api/types';

export type NodeShape =
  | 'round-rectangle'
  | 'diamond'
  | 'triangle'
  | 'star'
  | 'ellipse'
  | 'tag'
  | 'hexagon'
  | 'round-octagon';

export type LineStyle = 'solid' | 'dashed' | 'dotted' | 'double';

/** Minimum opacity for inferred elements (opacity ∝ confidence, floored). */
export const MIN_INFERRED_OPACITY = 0.3;

/** Mid-tone colours readable on both the light and dark canvas. */
export const EPISTEMIC_COLOR: Record<Epistemic, string> = {
  observed: '#2e8b57',
  inferred: '#3b7dd8',
  predicted: '#9b59b6',
  simulated: '#d9a400',
  unknown: '#8a919c',
};

export const UNKNOWN_FILL = '#9aa1ab';

export interface KindSpec {
  label: string;
  shape: NodeShape;
  color: string;
  width: number;
  height: number;
}

export const NODE_KIND: Record<NodeKind, KindSpec> = {
  internet: { label: 'Internet', shape: 'round-rectangle', color: '#9fb3c8', width: 64, height: 36 },
  hop: { label: 'Upstream hop', shape: 'round-octagon', color: '#b0a48a', width: 26, height: 26 },
  gateway: { label: 'Gateway', shape: 'diamond', color: '#e8a33d', width: 40, height: 40 },
  access_point: { label: 'Access point', shape: 'triangle', color: '#4fb3a9', width: 34, height: 30 },
  subnet: { label: 'Subnet', shape: 'round-rectangle', color: '#8fa4bf', width: 40, height: 40 },
  observer: { label: 'This computer', shape: 'star', color: '#d94f70', width: 38, height: 38 },
  device: { label: 'Device', shape: 'ellipse', color: '#6b8fd6', width: 26, height: 26 },
  service: { label: 'Service', shape: 'tag', color: '#a58fd6', width: 18, height: 14 },
  dns_resolver: { label: 'DNS resolver', shape: 'hexagon', color: '#5fae5f', width: 30, height: 30 },
};

export interface EdgeKindSpec {
  label: string;
  color: string;
}

export const EDGE_KIND: Record<EdgeKind, EdgeKindSpec> = {
  default_route: { label: 'Default route', color: '#d0613f' },
  routes_via: { label: 'Routes via', color: '#e8a33d' },
  member_of_subnet: { label: 'Member of subnet', color: '#8fa4bf' },
  associated_with: { label: 'Associated with', color: '#4fb3a9' },
  resolves_via: { label: 'Resolves via', color: '#5fae5f' },
  advertises: { label: 'Advertises', color: '#a58fd6' },
  next_hop_observed: { label: 'Next hop observed', color: '#b0a48a' },
};

const FALLBACK_KIND: KindSpec = NODE_KIND.device;
const FALLBACK_EDGE: EdgeKindSpec = { label: 'Edge', color: '#8a919c' };

export function kindSpec(kind: string): KindSpec {
  return NODE_KIND[kind as NodeKind] ?? FALLBACK_KIND;
}

export function edgeKindSpec(kind: string): EdgeKindSpec {
  return EDGE_KIND[kind as EdgeKind] ?? FALLBACK_EDGE;
}

export const ARTICULATION_TOOLTIP = 'Single point of failure in this logical model';

export interface EpistemicVisual {
  lineStyle: LineStyle;
  opacity: number;
  color: string;
}

/**
 * observed = solid; inferred = dashed, opacity ∝ confidence (min 0.3);
 * predicted = dotted; simulated = double ("hatched-ish"); unknown = grey.
 */
export function epistemicVisual(epistemic: Epistemic, confidence: number): EpistemicVisual {
  const color = EPISTEMIC_COLOR[epistemic] ?? EPISTEMIC_COLOR.unknown;
  switch (epistemic) {
    case 'observed':
      return { lineStyle: 'solid', opacity: 1, color };
    case 'inferred': {
      const c = Number.isFinite(confidence) ? confidence : 0;
      return { lineStyle: 'dashed', opacity: clamp(c, MIN_INFERRED_OPACITY, 1), color };
    }
    case 'predicted':
      return { lineStyle: 'dotted', opacity: 1, color };
    case 'simulated':
      return { lineStyle: 'double', opacity: 1, color };
    default:
      return { lineStyle: 'solid', opacity: 1, color: EPISTEMIC_COLOR.unknown };
  }
}

export interface NodeVisual {
  shape: NodeShape;
  width: number;
  height: number;
  color: string;
  borderColor: string;
  borderStyle: LineStyle;
  borderWidth: number;
  opacity: number;
}

type StyledNode = Pick<GraphNode, 'kind' | 'epistemic' | 'confidence'> & Partial<Pick<GraphNode, 'label' | 'attrs'>>;

/**
 * Upstream hop that did not answer (traceroute "*"); may hide several devices.
 * The backend's `attrs.anonymous` ("true" | "false") decides; the label starting with `*` is only
 * a fallback for graphs built before the attribute existed.
 */
export function isAnonymousHop(node: StyledNode): boolean {
  if (node.kind !== 'hop') return false;
  const attr = node.attrs?.anonymous;
  if (attr === 'true') return true;
  if (attr === 'false') return false;
  return (node.label ?? '').trim().startsWith('*');
}

export const ANONYMOUS_HOP_TOOLTIP = 'Anonymous hop (*): no reply; may hide several devices';

export function nodeStyle(node: StyledNode, articulation = false): NodeVisual {
  const spec = kindSpec(node.kind);
  const epi = epistemicVisual(node.epistemic, node.confidence);
  const anonymous = isAnonymousHop(node);
  let borderWidth = node.epistemic === 'simulated' ? 5 : 2;
  if (articulation) borderWidth = 6;
  return {
    shape: spec.shape,
    width: spec.width,
    height: spec.height,
    // Anonymous hops are greyed with a dashed border: present, but unidentified.
    color: node.epistemic === 'unknown' || anonymous ? UNKNOWN_FILL : spec.color,
    borderColor: anonymous ? EPISTEMIC_COLOR.unknown : epi.color,
    borderStyle: anonymous && epi.lineStyle === 'solid' ? 'dashed' : epi.lineStyle,
    borderWidth,
    opacity: epi.opacity,
  };
}

export interface EdgeVisual {
  lineStyle: Exclude<LineStyle, 'double'>;
  /** Custom dash pattern (simulated: dash-dot "hatched" look); null = cytoscape default. */
  dashPattern: number[] | null;
  color: string;
  width: number;
  opacity: number;
}

export const SIMULATED_DASH = [6, 2, 1, 2];

export function edgeStyle(edge: Pick<GraphEdge, 'kind' | 'epistemic' | 'confidence'>, bridge = false): EdgeVisual {
  const epi = epistemicVisual(edge.epistemic, edge.confidence);
  const simulated = edge.epistemic === 'simulated';
  return {
    // Edges cannot be drawn "double"; simulated uses a dash-dot pattern instead.
    lineStyle: simulated ? 'dashed' : (epi.lineStyle as EdgeVisual['lineStyle']),
    dashPattern: simulated ? SIMULATED_DASH : null,
    color: edge.epistemic === 'unknown' ? EPISTEMIC_COLOR.unknown : edgeKindSpec(edge.kind).color,
    width: bridge ? 5 : 2,
    opacity: epi.opacity,
  };
}

export interface StylesheetOptions {
  showLabels: boolean;
  textColor: string;
  backgroundColor: string;
}

export interface StyleBlock {
  selector: string;
  style: Record<string, unknown>;
}

/** Cytoscape stylesheet; per-element visuals come from data fields set by toElements(). */
export function buildStylesheet(o: StylesheetOptions): StyleBlock[] {
  return [
    {
      selector: 'node',
      style: {
        shape: 'data(shape)',
        width: 'data(width)',
        height: 'data(height)',
        'background-color': 'data(color)',
        'border-color': 'data(borderColor)',
        'border-style': 'data(borderStyle)',
        'border-width': 'data(borderWidth)',
        opacity: 'data(opacity)',
        label: o.showLabels ? 'data(label)' : '',
        color: o.textColor,
        'font-size': 10,
        'text-valign': 'bottom',
        'text-margin-y': 4,
        'text-outline-color': o.backgroundColor,
        'text-outline-width': 2,
        'min-zoomed-font-size': 7,
      },
    },
    {
      selector: 'node:parent',
      style: {
        'background-opacity': 0.12,
        'border-width': 'data(borderWidth)',
        padding: 18,
        // Subnet names stay visible even with labels off: few and orienting.
        label: 'data(label)',
        'text-valign': 'top',
        'text-halign': 'center',
        'text-margin-y': -4,
        'font-weight': 'bold',
      },
    },
    {
      selector: 'node.articulation',
      style: { 'border-color': '#b3261e', 'border-width': 'data(borderWidth)' },
    },
    {
      // [lineStyle]: only real edges (layout-helper edges carry no visual data).
      selector: 'edge[lineStyle]',
      style: {
        width: 'data(width)',
        'line-color': 'data(color)',
        'line-style': 'data(lineStyle)',
        opacity: 'data(opacity)',
        'curve-style': 'bezier',
        'target-arrow-shape': 'none',
        'target-arrow-color': 'data(color)',
        'arrow-scale': 0.8,
        label: o.showLabels ? 'data(label)' : '',
        'font-size': 8,
        color: o.textColor,
        'text-outline-color': o.backgroundColor,
        'text-outline-width': 2,
        'text-rotation': 'autorotate',
        'min-zoomed-font-size': 7,
      },
    },
    { selector: 'edge.directed', style: { 'target-arrow-shape': 'triangle' } },
    { selector: 'edge.epi-simulated', style: { 'line-dash-pattern': SIMULATED_DASH } },
    { selector: 'edge.layout-helper', style: { display: 'none' } },
    {
      selector: ':selected',
      style: { 'overlay-color': '#1f5fbf', 'overlay-opacity': 0.25, 'overlay-padding': 6 },
    },
  ];
}

function clamp(v: number, lo: number, hi: number): number {
  return Math.min(hi, Math.max(lo, v));
}
