// cytoscape-fcose ships no type declarations. Register with:
//   import cytoscape from 'cytoscape'; import fcose from 'cytoscape-fcose';
//   cytoscape.use(fcose);
declare module 'cytoscape-fcose' {
  import type { Ext } from 'cytoscape';
  const fcose: Ext;
  export default fcose;
}
