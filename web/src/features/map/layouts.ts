// Pure layout option builders. Animations are off (plan §12: clarity over effects).
export type MapLayout = 'hierarchical' | 'force';

export const LAYOUT_LABEL: Record<MapLayout, string> = {
  hierarchical: 'Hierarchical',
  force: 'Force',
};

export function layoutOptions(layout: MapLayout, large: boolean): Record<string, unknown> {
  if (layout === 'hierarchical') {
    return {
      name: 'dagre',
      rankDir: 'TB',
      nodeSep: 24,
      rankSep: 70,
      fit: true,
      padding: 30,
      animate: false,
    };
  }
  return {
    name: 'fcose',
    quality: large ? 'draft' : 'default',
    randomize: true,
    animate: false,
    fit: true,
    padding: 30,
    nodeDimensionsIncludeLabels: false,
    idealEdgeLength: 70,
    nodeRepulsion: 6500,
    nestingFactor: 0.1,
  };
}
