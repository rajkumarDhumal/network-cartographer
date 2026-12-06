import { expect, it, vi } from 'vitest';
import cytoscape, { type StylesheetJson } from 'cytoscape';
import dagre from 'cytoscape-dagre';
import fcose from 'cytoscape-fcose';
import { hierarchyEdges, toElements } from './elements';
import { sampleView } from './fixtures';
import { layoutOptions } from './layouts';
import { buildStylesheet } from './style';

cytoscape.use(dagre);
cytoscape.use(fcose);

// Headless cytoscape (no renderer): checks the stylesheet, compound parents and both layouts.
it('applies styles and runs dagre (internet on top) and fcose layouts without warnings', () => {
  const warn = vi.spyOn(console, 'warn');
  const els = toElements(sampleView(), { minConfidence: 0, showMembership: true });
  const cy = cytoscape({
    headless: true,
    styleEnabled: true,
    elements: [...els, ...hierarchyEdges(els)],
    style: buildStylesheet({ showLabels: true, textColor: '#000', backgroundColor: '#fff' }) as unknown as StylesheetJson,
  });
  cy.nodes().union(cy.edges('.layout-helper')).layout(layoutOptions('hierarchical', false) as unknown as cytoscape.LayoutOptions).run();
  const y = (id: string) => cy.getElementById(id).position().y;
  expect(y('inet')).toBeLessThan(y('gw'));
  expect(y('gw')).toBeLessThan(y('printer'));
  expect(cy.getElementById('printer').parent().first().id()).toBe('sn');
  expect(cy.getElementById('e-me-gw').style('line-style')).toBe('dashed');
  expect(cy.getElementById('gw').style('shape')).toBe('diamond');
  cy.elements().not('.layout-helper').layout(layoutOptions('force', false) as unknown as cytoscape.LayoutOptions).run();
  expect(warn.mock.calls.map((c) => String(c[0]))).toEqual([]);
});
