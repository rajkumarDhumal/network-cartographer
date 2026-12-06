// Map layout cost at N devices (plan §15 "UI, 2,000 elements"): headless cytoscape, same layout
// options as web/src/features/map/layouts.ts. Measures the one-off layout block on the main thread;
// pan/zoom frame rate needs a real browser (see doc/research/perf_2026-12.md).
// Usage: node scripts/perf/map-layout.mjs [N ...]
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const here = path.dirname(fileURLToPath(import.meta.url));
const require = createRequire(path.join(here, '..', '..', 'web', 'package.json'));
const cytoscape = require('cytoscape');
cytoscape.use(require('cytoscape-dagre'));
cytoscape.use(require('cytoscape-fcose'));

function layoutOptions(layout, large) {
  if (layout === 'hierarchical') return { name: 'dagre', rankDir: 'TB', nodeSep: 24, rankSep: 70, fit: true, padding: 30, animate: false };
  return {
    name: 'fcose', quality: large ? 'draft' : 'default', randomize: true, animate: false, fit: true, padding: 30,
    nodeDimensionsIncludeLabels: false, idealEdgeLength: 70, nodeRepulsion: 6500, nestingFactor: 0.1,
  };
}

// Same shape as the server's l3_connectivity projection: internet, gateway, observer, AP, subnet compound, N devices.
// withMembership = the "show membership" toggle (adds N member_of_subnet edges).
function elements(n, withMembership) {
  const els = [
    { group: 'nodes', data: { id: 'internet', label: 'Internet' } },
    { group: 'nodes', data: { id: 'subnet', label: '10.0.0.0/16' } },
    { group: 'nodes', data: { id: 'gw', label: 'Gateway', parent: 'subnet' } },
    { group: 'nodes', data: { id: 'observer', label: 'You', parent: 'subnet' } },
    { group: 'nodes', data: { id: 'ap', label: 'AP' } },
    { group: 'edges', data: { id: 'e-gw-inet', source: 'gw', target: 'internet' } },
    { group: 'edges', data: { id: 'e-obs-ap', source: 'observer', target: 'ap' } },
  ];
  for (let i = 0; i < n; i++) {
    els.push({ group: 'nodes', data: { id: `d${i}`, label: `10.0.${(i / 250) | 0}.${(i % 250) + 1}`, parent: 'subnet' } });
    if (withMembership) els.push({ group: 'edges', data: { id: `m${i}`, source: `d${i}`, target: 'gw' } });
  }
  return els;
}

const sizes = process.argv.slice(2).map(Number).filter((x) => x > 0);
console.log('| devices | elements | layout | build ms | layout ms |');
console.log('|---|---|---|---|---|');
for (const n of sizes.length ? sizes : [100, 500, 1000, 2000]) {
  for (const [layout, membership] of [['hierarchical', false], ['force', false], ['force', true]]) {
    const els = elements(n, membership);
    const large = els.length >= 1500;
    let t = performance.now();
    const cy = cytoscape({ headless: true, styleEnabled: true, elements: els, style: [{ selector: 'node', style: { width: 24, height: 24 } }] });
    const build = performance.now() - t;
    t = performance.now();
    try {
      cy.elements().layout(layoutOptions(layout, large)).run();
      console.log(`| ${n} | ${els.length} | ${layout}${membership ? ' + membership edges' : ''}${large ? ' (draft)' : ''} | ${build.toFixed(0)} | ${(performance.now() - t).toFixed(0)} |`);
    } catch (e) {
      console.log(`| ${n} | ${els.length} | ${layout} | ${build.toFixed(0)} | error: ${e.message} |`);
    }
    cy.destroy();
  }
}
