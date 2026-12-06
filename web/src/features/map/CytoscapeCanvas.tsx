import { useEffect, useRef, useState } from 'react';
import cytoscape, { type Core, type ElementDefinition, type StylesheetJson } from 'cytoscape';
import dagre from 'cytoscape-dagre';
import fcose from 'cytoscape-fcose';
import { LAYOUT_HELPER_CLASS } from './elements';
import { layoutOptions, type MapLayout } from './layouts';
import type { StyleBlock } from './style';

let registered = false;
function registerExtensions() {
  if (registered) return;
  cytoscape.use(dagre);
  cytoscape.use(fcose);
  registered = true;
}

export type MapSelection = { type: 'node' | 'edge'; id: string } | null;

interface Props {
  /** Visible elements (from toElements). */
  elements: ElementDefinition[];
  /** Hidden rank edges for the hierarchical layout (from hierarchyEdges). */
  helperEdges: ElementDefinition[];
  layout: MapLayout;
  /** Changing this resets the canvas and re-runs the layout (e.g. snapshot id). */
  resetKey: string;
  stylesheet: StyleBlock[];
  /** ≥ LARGE_GRAPH_ELEMENTS: texture on viewport, hide edges while panning/zooming. */
  large: boolean;
  onSelect: (sel: MapSelection) => void;
}

/**
 * Mounts cytoscape in a ref'd div and destroys it on unmount. Filter changes within the same
 * snapshot/layout only add/remove elements; the layout re-runs only when something was added.
 */
export function CytoscapeCanvas({ elements, helperEdges, layout, resetKey, stylesheet, large, onSelect }: Props) {
  const containerRef = useRef<HTMLDivElement>(null);
  const [cy, setCy] = useState<Core | null>(null);
  const onSelectRef = useRef(onSelect);
  onSelectRef.current = onSelect;
  const lastKey = useRef<string | null>(null);

  useEffect(() => {
    const container = containerRef.current;
    if (!container) return;
    registerExtensions();
    const instance = cytoscape({
      container,
      elements: [],
      boxSelectionEnabled: false,
      minZoom: 0.05,
      maxZoom: 4,
      textureOnViewport: large,
      hideEdgesOnViewport: large,
      pixelRatio: large ? 1 : 'auto',
    });
    instance.on('tap', 'node', (ev) => onSelectRef.current({ type: 'node', id: ev.target.id() }));
    instance.on('tap', 'edge', (ev) => onSelectRef.current({ type: 'edge', id: ev.target.id() }));
    instance.on('tap', (ev) => {
      if (ev.target === instance) onSelectRef.current(null);
    });
    // Native tooltip (e.g. articulation points: "single point of failure in this logical model").
    instance.on('mouseover', 'node', (ev) => {
      container.title = String(ev.target.data('tooltip') ?? '');
    });
    instance.on('mouseout', 'node', () => {
      container.title = '';
    });
    lastKey.current = null;
    setCy(instance);
    return () => {
      instance.destroy();
      setCy(null);
    };
  }, [large]);

  useEffect(() => {
    if (!cy) return;
    cy.style(stylesheet as unknown as StylesheetJson);
  }, [cy, stylesheet]);

  useEffect(() => {
    if (!cy) return;
    const key = `${resetKey}|${layout}`;
    const all = [...elements, ...helperEdges];
    let added = false;
    cy.batch(() => {
      if (key !== lastKey.current) {
        cy.elements().remove();
        cy.add(all);
        added = true;
        return;
      }
      const wanted = new Map(all.map((e) => [String(e.data.id), e]));
      cy.elements()
        .filter((e) => !wanted.has(e.id()))
        .remove();
      const missing = all.filter((e) => cy.getElementById(String(e.data.id)).empty());
      if (missing.length > 0) {
        cy.add(missing);
        added = true;
      }
      // Children whose subnet was hidden/re-shown change compound parent.
      for (const def of elements) {
        if (def.group !== 'nodes') continue;
        const node = cy.getElementById(String(def.data.id));
        const want = (def.data.parent as string | undefined) ?? null;
        const have = (node.data('parent') as string | undefined) ?? null;
        if (want !== have) node.move({ parent: want });
      }
    });
    lastKey.current = key;
    if (!added) return;
    const eles =
      layout === 'hierarchical'
        ? cy.nodes().union(cy.edges(`.${LAYOUT_HELPER_CLASS}`))
        : cy.elements().not(`.${LAYOUT_HELPER_CLASS}`);
    eles.layout(layoutOptions(layout, large) as unknown as cytoscape.LayoutOptions).run();
  }, [cy, elements, helperEdges, layout, resetKey, large]);

  return <div ref={containerRef} className="map-canvas" data-testid="map-canvas" />;
}
