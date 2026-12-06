import { useMemo, useState } from 'react';
import { useEnterpriseReport, useEnterpriseStatus } from '../api/enterprise';
import type { EnterpriseReport, WhatIfResult } from '../api/enterprise.types';
import { networkName, pickCurrentNetwork, useNetworks } from '../api/networks';
import { ApiProblem } from '../api/problem';
import { EpistemicBadge } from '../components/EpistemicBadge';
import { ErrorNote, Loading } from '../components/QueryState';
import {
  AliasesTable,
  IpIdSection,
  NotesList,
  RunPanel,
  SubnetsTable,
  SummaryCards,
  TreeSection,
  WhatIfPanel,
} from '../features/enterprise/EnterpriseParts';
import { GraphView } from '../features/enterprise/GraphView';

/** /enterprise — enterprise-scale L3 map (Phase 11). Needs a Probe-tier authorization to run. */
export function EnterprisePage() {
  const networks = useNetworks();
  const [networkSel, setNetworkSel] = useState<string | null>(null);
  const items = networks.data?.items ?? [];
  const networkId = networkSel ?? pickCurrentNetwork(items)?.id;
  const status = useEnterpriseStatus(networkId);
  const report = useEnterpriseReport(networkId);
  const notFound = report.error instanceof ApiProblem && report.error.status === 404;

  return (
    <section className="page">
      <header className="page-header">
        <h1>Enterprise map</h1>
        {items.length > 1 && (
          <label className="small">
            Network{' '}
            <select value={networkId ?? ''} onChange={(e) => setNetworkSel(e.target.value)}>
              {items.map((n) => (
                <option key={n.id} value={n.id}>
                  {networkName(n)}
                </option>
              ))}
            </select>
          </label>
        )}
      </header>
      <p className="small muted">
        Maps a large routed network from multi-destination traces: subnets, routers, a site tree and an L3 graph.
        Traces are <EpistemicBadge status="observed" showLabel />; subnets, routers and graph edges are{' '}
        <EpistemicBadge status="inferred" showLabel />; what-if results are <EpistemicBadge status="simulated" showLabel />.
      </p>

      <RunPanel networkId={networkId} status={status.data} />

      {networks.isPending ? (
        <Loading what="networks" />
      ) : networks.isError ? (
        <ErrorNote error={networks.error} what="networks" />
      ) : networkId === undefined ? (
        <p className="muted">No network observed yet — start an observation session first.</p>
      ) : notFound ? (
        <p className="muted section-gap" data-testid="enterprise-empty">
          No enterprise map yet. With the owner’s Probe-tier authorization in place, press <strong>Run mapping</strong>.
        </p>
      ) : report.data ? (
        <EnterpriseView report={report.data} networkId={networkId} />
      ) : report.isError ? (
        <ErrorNote error={report.error} what="the enterprise report" />
      ) : (
        <Loading what="the enterprise report" />
      )}
    </section>
  );
}

export function EnterpriseView({ report, networkId }: { report: EnterpriseReport; networkId: string }) {
  const [selected, setSelected] = useState<string[]>([]);
  const [result, setResult] = useState<WhatIfResult | null>(null);
  const selSet = useMemo(() => new Set(selected), [selected]);
  const cutSet = useMemo(() => new Set(result?.cut_off ?? []), [result]);
  const toggle = (id: string) => setSelected((s) => (s.includes(id) ? s.filter((x) => x !== id) : [...s, id]));
  return (
    <>
      <SummaryCards report={report} />
      <NotesList notes={report.notes} />
      <TreeSection networkId={networkId} />
      <section className="card section-gap">
        <h2>L3 graph <EpistemicBadge status="inferred" showLabel /></h2>
        {report.graph.nodes.length === 0 ? (
          <p className="muted">The graph is empty.</p>
        ) : (
          <GraphView graph={report.graph} selected={selSet} cutOff={cutSet} onToggle={toggle} />
        )}
      </section>
      <WhatIfPanel
        networkId={networkId}
        graph={report.graph}
        selected={selected}
        onToggle={toggle}
        onClear={() => setSelected([])}
        onResult={setResult}
      />
      <SubnetsTable subnets={report.subnets} />
      <AliasesTable aliases={report.aliases} />
      <IpIdSection counters={report.ipid_counters} />
    </>
  );
}
