import { useCallback, useDeferredValue, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { useGraph, useGraphChangedAt, useRebuildGraph, type GraphQuery } from '../api/graph';
import { networkName, pickCurrentNetwork, useNetworks } from '../api/networks';
import { ApiProblem } from '../api/problem';
import type { GraphNode, GraphProjection } from '../api/types';
import { ActionError, ErrorNote, Loading } from '../components/QueryState';
import { CytoscapeCanvas, type MapSelection } from '../features/map/CytoscapeCanvas';
import {
  defaultShowMembership,
  filterView,
  hierarchyEdges,
  isLargeGraph,
  toElements,
  type ElementOptions,
} from '../features/map/elements';
import { LAYOUT_LABEL, type MapLayout } from '../features/map/layouts';
import { SelectionDrawer } from '../features/map/MapDrawer';
import { MapLegend } from '../features/map/MapLegend';
import { StatsBar } from '../features/map/StatsBar';
import { buildStylesheet } from '../features/map/style';

const PROJECTIONS: { value: GraphProjection; label: string }[] = [
  { value: 'l3_connectivity', label: 'L3 connectivity' },
  { value: 'service', label: 'Services' },
];

function cssVar(name: string, fallback: string): string {
  if (typeof window === 'undefined' || typeof getComputedStyle !== 'function') return fallback;
  const v = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
  return v || fallback;
}

/** /map — logical network map (plan §12 "Network Map"). */
export function MapPage() {
  const networks = useNetworks();
  const [networkSel, setNetworkSel] = useState<string | null>(null);
  const [projection, setProjection] = useState<GraphProjection>('l3_connectivity');
  const [layout, setLayout] = useState<MapLayout>('hierarchical');
  const [minConfidence, setMinConfidence] = useState(0);
  const deferredMin = useDeferredValue(minConfidence);
  /** null = automatic default (depends on the view). */
  const [membershipSel, setMembershipSel] = useState<boolean | null>(null);
  const [labelsSel, setLabelsSel] = useState<boolean | null>(null);
  const [selection, setSelection] = useState<MapSelection>(null);

  const networkItems = networks.data?.items ?? [];
  const networkId = networkSel ?? pickCurrentNetwork(networkItems)?.id;
  const q: GraphQuery = { networkId, projection };
  const graph = useGraph(q, !networks.isPending);
  const rebuild = useRebuildGraph(q);
  const changedAt = useGraphChangedAt();

  const view = graph.data;
  const showMembership = membershipSel ?? (view ? defaultShowMembership(view) : false);
  const large = view ? isLargeGraph(view) : false;
  const showLabels = labelsSel ?? !large;
  const stale = view !== undefined && changedAt > graph.dataUpdatedAt;

  const opts: ElementOptions = useMemo(
    () => ({ minConfidence: deferredMin, showMembership }),
    [deferredMin, showMembership],
  );
  const filtered = useMemo(() => (view ? filterView(view, opts) : null), [view, opts]);
  const elements = useMemo(() => (view ? toElements(view, opts) : []), [view, opts]);
  const helperEdges = useMemo(() => hierarchyEdges(elements), [elements]);
  const nodesById = useMemo(() => new Map<string, GraphNode>(view?.nodes.map((n) => [n.id, n])), [view]);
  const stylesheet = useMemo(
    () =>
      buildStylesheet({
        showLabels,
        textColor: cssVar('--text', '#1b1f24'),
        backgroundColor: cssVar('--surface', '#ffffff'),
      }),
    [showLabels],
  );

  const onSelect = useCallback((sel: MapSelection) => setSelection(sel), []);
  const closeDrawer = useCallback(() => setSelection(null), []);
  const doRebuild = () => rebuild.mutate();

  const notFound = graph.isError && graph.error instanceof ApiProblem && graph.error.status === 404;

  return (
    <section className="page page-wide map-page">
      <header className="page-header">
        <h1>Network Map</h1>
      </header>

      <div className="toolbar map-toolbar">
        <label className="small">
          Network{' '}
          <select
            aria-label="Network"
            value={networkId ?? ''}
            onChange={(e) => {
              setNetworkSel(e.target.value || null);
              setSelection(null);
            }}
          >
            {networkId === undefined && <option value="">Most recent</option>}
            {networkItems.map((n) => (
              <option key={n.id} value={n.id}>
                {networkName(n)}
              </option>
            ))}
          </select>
        </label>
        <label className="small">
          Projection{' '}
          <select
            aria-label="Projection"
            value={projection}
            onChange={(e) => {
              setProjection(e.target.value as GraphProjection);
              setSelection(null);
            }}
          >
            {PROJECTIONS.map((p) => (
              <option key={p.value} value={p.value}>
                {p.label}
              </option>
            ))}
          </select>
        </label>
        <label className="small">
          Layout{' '}
          <select aria-label="Layout" value={layout} onChange={(e) => setLayout(e.target.value as MapLayout)}>
            {(Object.keys(LAYOUT_LABEL) as MapLayout[]).map((l) => (
              <option key={l} value={l}>
                {LAYOUT_LABEL[l]}
              </option>
            ))}
          </select>
        </label>
        <label className="small map-slider">
          Hide below{' '}
          <input
            type="range"
            min={0}
            max={1}
            step={0.05}
            value={minConfidence}
            aria-label="Hide below confidence"
            onChange={(e) => setMinConfidence(Number(e.target.value))}
          />{' '}
          <output className="mono">{minConfidence.toFixed(2)}</output>
        </label>
        <label className="small">
          <input
            type="checkbox"
            checked={showMembership}
            onChange={(e) => setMembershipSel(e.target.checked)}
          />{' '}
          Membership edges
        </label>
        <label className="small">
          <input type="checkbox" checked={showLabels} onChange={(e) => setLabelsSel(e.target.checked)} /> Labels
        </label>
        <button
          type="button"
          className="btn btn-small"
          onClick={doRebuild}
          disabled={rebuild.isPending || networks.isPending}
          title="Build a fresh graph snapshot from the latest observations"
        >
          {rebuild.isPending ? 'Rebuilding…' : 'Rebuild'}
        </button>
      </div>

      {stale && (
        <div className="banner banner-warning map-stale" role="status">
          New observations arrived since this snapshot; the map is not re-laid out automatically.{' '}
          <button type="button" className="btn btn-small" onClick={doRebuild} disabled={rebuild.isPending}>
            Graph changed — Refresh
          </button>
        </div>
      )}
      {rebuild.isError && <ActionError error={rebuild.error} action="Rebuild graph" />}

      <MapLegend />

      {networks.isPending || graph.isPending ? (
        <div className="card">
          <Loading what="the network map" />
        </div>
      ) : notFound ? (
        <div className="card">
          <p>No network has been observed yet, so there is nothing to map.</p>
          <p className="muted">
            Start a session on the <Link to="/">Dashboard</Link>; the map is built from its observations.
          </p>
        </div>
      ) : graph.isError ? (
        <ErrorNote error={graph.error} what="the network map" />
      ) : view && filtered ? (
        <>
          <StatsBar view={view} filtered={filtered} />
          <div className={selection ? 'map-body map-body-open' : 'map-body'}>
            <CytoscapeCanvas
              elements={elements}
              helperEdges={helperEdges}
              layout={layout}
              resetKey={view.snapshot_id}
              stylesheet={stylesheet}
              large={large}
              onSelect={onSelect}
            />
            <SelectionDrawer view={view} selection={selection} nodesById={nodesById} onClose={closeDrawer} />
          </div>
        </>
      ) : null}
    </section>
  );
}
