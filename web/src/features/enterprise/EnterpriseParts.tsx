import { useState } from 'react';
import { Link } from 'react-router-dom';
import { useEnterpriseTree, useRunEnterprise, useWhatIf } from '../../api/enterprise';
import type {
  AggregateEntry,
  AliasSet,
  EnterpriseReport,
  EnterpriseStatus,
  InferredSubnet,
  L3Graph,
  WhatIfResult,
} from '../../api/enterprise.types';
import { ApiProblem } from '../../api/problem';
import { EpistemicBadge } from '../../components/EpistemicBadge';
import { ActionError, ErrorNote, Loading } from '../../components/QueryState';
import { formatDateTime } from '../sessions/format';
import {
  childrenOf,
  COUNTER_LABELS,
  METHOD_LABELS,
  PHASE_LABELS,
  pct,
  PROBE_NOTE,
  redactHw,
  rolesText,
} from './enterprise';

const nf = new Intl.NumberFormat('en-US');
const n0 = (n: number) => nf.format(Math.round(n));

// ---------------------------------------------------------------- run panel

export function ProblemHint({ error }: { error: unknown }) {
  if (!(error instanceof ApiProblem)) return null;
  if (error.status === 403)
    return (
      <p className="small" data-testid="enterprise-403">
        A Probe-tier authorization is required, and every target must lie inside its scope.{' '}
        <Link to="/settings">Check authorizations in Settings</Link>.
      </p>
    );
  if (error.status === 409)
    return (
      <p className="small" data-testid="enterprise-409">
        An enterprise mapping run is already in progress; wait for it to finish.
      </p>
    );
  return null;
}

export function parseTargets(text: string): string[] {
  return text
    .split(/[\s,;]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

export function RunPanel({ networkId, status }: { networkId: string | undefined; status: EnterpriseStatus | undefined }) {
  const [targets, setTargets] = useState('');
  const [maxProbes, setMaxProbes] = useState('20000');
  const [hints, setHints] = useState(true);
  const [alias, setAlias] = useState(true);
  const run = useRunEnterprise(networkId);
  const running = status?.running === true;
  const mp = Number(maxProbes);
  const mpValid = Number.isInteger(mp) && mp >= 1 && mp <= 1_000_000;
  return (
    <section className="card capture-bar" aria-label="Enterprise run" data-testid="enterprise-run-panel">
      <p className="banner banner-info small" data-testid="enterprise-probe-note">
        {PROBE_NOTE}
      </p>
      <div className="capture-row">
        <label className="small">
          Target CIDRs (optional){' '}
          <input
            type="text"
            value={targets}
            onChange={(e) => setTargets(e.target.value)}
            placeholder="empty = the whole authorized scope, e.g. 10.0.0.0/16, 10.4.0.0/20"
            size={50}
            disabled={running}
            aria-label="Target CIDRs"
          />
        </label>
        <label className="small">
          Max probes{' '}
          <input
            type="number"
            min={1}
            max={1000000}
            value={maxProbes}
            onChange={(e) => setMaxProbes(e.target.value)}
            disabled={running}
            aria-label="Max probes"
          />
        </label>
        <label className="small">
          <input type="checkbox" checked={hints} onChange={(e) => setHints(e.target.checked)} disabled={running} /> Name
          hints (rDNS, AD, PAC)
        </label>
        <label className="small">
          <input type="checkbox" checked={alias} onChange={(e) => setAlias(e.target.checked)} disabled={running} /> Alias
          resolution (IP-ID)
        </label>
        <span className="capture-buttons">
          <button
            type="button"
            className="btn btn-primary"
            disabled={running || run.isPending || networkId === undefined || !mpValid}
            onClick={() =>
              run.mutate({ targets: parseTargets(targets), max_probes: mp, use_hints: hints, alias_resolution: alias })
            }
          >
            {running || run.isPending ? 'Running…' : 'Run mapping'}
          </button>
        </span>
      </div>
      <p className="small" data-testid="enterprise-state">
        {running ? <span className="tag tag-ok">running</span> : <span className="tag tag-info">idle</span>}
        {status?.error && <span className="error-note"> Last run failed: {status.error}</span>}
      </p>
      {running && status && (
        <div className="job-progress small" data-testid="enterprise-progress">
          <progress
            max={status.max_probes || 1}
            value={status.max_probes ? status.probes_sent : undefined}
            aria-label="Probe budget used"
          />
          <span>
            {status.phase ? (PHASE_LABELS[status.phase] ?? status.phase) : 'starting'} — {n0(status.probes_sent)} /{' '}
            {n0(status.max_probes)} probes
          </span>
        </div>
      )}
      {run.isError && (
        <>
          <ActionError error={run.error} action="Could not start the run" />
          <ProblemHint error={run.error} />
        </>
      )}
    </section>
  );
}

// ---------------------------------------------------------------- summary

export function SummaryCards({ report }: { report: EnterpriseReport }) {
  const s = report.sampling;
  const est = s.estimated_hosts;
  return (
    <div className="grid section-gap" data-testid="enterprise-summary">
      <div className="card">
        <h3>Subnets <EpistemicBadge status="inferred" /></h3>
        <p className="big" data-testid="sum-subnets">{n0(report.subnets.length)}</p>
      </div>
      <div className="card">
        <h3>Routers (alias sets) <EpistemicBadge status="inferred" /></h3>
        <p className="big" data-testid="sum-routers">{n0(report.aliases.length)}</p>
      </div>
      <div className="card">
        <h3>Traces <EpistemicBadge status="observed" /></h3>
        <p className="big" data-testid="sum-traces">{n0(report.traces)}</p>
      </div>
      <div className="card">
        <h3>Probes used / budget</h3>
        <p className="big" data-testid="sum-probes">
          {n0(s.probes_sent)} / {n0(s.budget.max_probes)}
        </p>
        <p className="small">
          {s.within_budget ? (
            <span className="tag tag-ok">within budget</span>
          ) : (
            <span className="tag tag-bad">over budget</span>
          )}
        </p>
      </div>
      <div className="card">
        <h3>Estimated live hosts <EpistemicBadge status="inferred" /></h3>
        <p className="big" data-testid="sum-hosts">
          {est ? n0(est[0]) : '—'}
        </p>
        <p className="small muted">
          {est ? `90% interval ${n0(est[1])}–${n0(est[2])}; ` : ''}
          {n0(s.hosts_found)} found in {n0(s.blocks_probed)} of {n0(s.blocks_total)} blocks
        </p>
      </div>
      <p className="small muted" style={{ gridColumn: '1 / -1' }}>
        Scope {report.scope.join(', ') || '—'} · finished {formatDateTime(report.finished_at)}
      </p>
    </div>
  );
}

// ---------------------------------------------------------------- tree

const CHILD_PAGE = 200;

function TreeNode({
  entry,
  tree,
  depth,
  expanded,
  toggle,
  hostsLoading,
}: {
  entry: AggregateEntry;
  tree: AggregateEntry[];
  depth: number;
  expanded: Set<string>;
  toggle: (e: AggregateEntry) => void;
  hostsLoading: boolean;
}) {
  const [shown, setShown] = useState(CHILD_PAGE);
  const open = expanded.has(entry.id);
  const kids = open ? childrenOf(tree, entry.id) : [];
  const expandable = entry.kind !== 'host';
  const roles = rolesText(entry.roles);
  return (
    <li style={{ listStyle: 'none', marginLeft: depth ? 18 : 0 }} data-testid={`tree-${entry.id}`}>
      <div>
        {expandable ? (
          <button
            type="button"
            className="btn btn-small"
            aria-expanded={open}
            aria-label={`${open ? 'Collapse' : 'Expand'} ${entry.label}`}
            onClick={() => toggle(entry)}
          >
            {open ? '▾' : '▸'}
          </button>
        ) : (
          <span style={{ display: 'inline-block', width: 24 }} />
        )}{' '}
        <strong className={entry.kind === 'site' ? '' : 'mono'}>{entry.label}</strong> <small className="muted">{entry.kind}</small>{' '}
        <EpistemicBadge status={entry.epistemic} />{' '}
        <span className="small muted">
          {entry.kind === 'site' && `${n0(entry.subnets)} subnets, `}
          {entry.kind !== 'host' && `${n0(entry.hosts)} hosts`}
          {entry.routers > 0 && `, ${n0(entry.routers)} routers`}
          {roles && ` · roles: ${roles}`}
        </span>
      </div>
      {open && entry.kind === 'subnet' && hostsLoading && <p className="small muted">Loading hosts…</p>}
      {open && kids.length > 0 && (
        <ul style={{ margin: 0, padding: 0 }}>
          {kids.slice(0, shown).map((k) => (
            <TreeNode key={k.id} entry={k} tree={tree} depth={depth + 1} expanded={expanded} toggle={toggle} hostsLoading={hostsLoading} />
          ))}
          {kids.length > shown && (
            <li style={{ listStyle: 'none', marginLeft: 18 }}>
              <button type="button" className="btn btn-small" onClick={() => setShown(shown + CHILD_PAGE)}>
                Show more ({kids.length - shown} hidden)
              </button>
            </li>
          )}
        </ul>
      )}
    </li>
  );
}

export function TreeSection({ networkId }: { networkId: string | undefined }) {
  const [expanded, setExpanded] = useState<Set<string>>(new Set());
  const [wantHosts, setWantHosts] = useState(false);
  const base = useEnterpriseTree(networkId, false, true);
  const withHosts = useEnterpriseTree(networkId, true, wantHosts);
  const tree = withHosts.data ?? base.data;
  const toggle = (e: AggregateEntry) => {
    if (e.kind === 'subnet') setWantHosts(true); // hosts load on demand
    setExpanded((s) => {
      const n = new Set(s);
      if (n.has(e.id)) n.delete(e.id);
      else n.add(e.id);
      return n;
    });
  };
  const roots = tree ? tree.filter((e) => e.kind === 'site' || e.parent === null) : [];
  return (
    <section className="card section-gap" data-testid="enterprise-tree">
      <h2>Site → subnet → host <EpistemicBadge status="inferred" showLabel /></h2>
      {base.isPending ? (
        <Loading what="the tree" />
      ) : base.isError && !tree ? (
        <ErrorNote error={base.error} what="the tree" />
      ) : (
        <ul style={{ margin: 0, padding: 0 }}>
          {roots.map((r) => (
            <TreeNode
              key={r.id}
              entry={r}
              tree={tree ?? []}
              depth={0}
              expanded={expanded}
              toggle={toggle}
              hostsLoading={wantHosts && withHosts.isPending}
            />
          ))}
        </ul>
      )}
      {withHosts.isError && <ErrorNote error={withHosts.error} what="hosts" />}
    </section>
  );
}

// ---------------------------------------------------------------- tables

function Evidence({ lines }: { lines: string[] }) {
  if (lines.length === 0) return <span className="muted">—</span>;
  return (
    <details>
      <summary>{lines.length} line{lines.length === 1 ? '' : 's'}</summary>
      <ul className="small">
        {lines.map((l, i) => (
          <li key={i}>{redactHw(l)}</li>
        ))}
      </ul>
    </details>
  );
}

const methods = (m: string[]) => m.map((x) => METHOD_LABELS[x] ?? x).join(', ');

export function SubnetsTable({ subnets }: { subnets: InferredSubnet[] }) {
  const [shown, setShown] = useState(300);
  return (
    <section className="card section-gap" data-testid="enterprise-subnets">
      <h2>Subnets <EpistemicBadge status="inferred" showLabel /></h2>
      {subnets.length === 0 ? (
        <p className="muted">No subnets inferred.</p>
      ) : (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th scope="col">CIDR</th>
                <th scope="col">Gateway</th>
                <th scope="col">Distance</th>
                <th scope="col">Hosts</th>
                <th scope="col">Methods</th>
                <th scope="col">Confidence</th>
                <th scope="col">Site / role</th>
                <th scope="col">Evidence</th>
              </tr>
            </thead>
            <tbody>
              {subnets.slice(0, shown).map((s) => (
                <tr key={s.id}>
                  <td className="mono">{s.cidr}</td>
                  <td className="mono">{s.gateway ?? '—'}</td>
                  <td>{s.distance ?? '—'}</td>
                  <td>{n0(s.responsive_hosts)}</td>
                  <td>{methods(s.methods)}</td>
                  <td>
                    {pct(s.confidence)} <EpistemicBadge status={s.epistemic} confidence={s.confidence} />
                  </td>
                  <td>{[s.site, s.role].filter(Boolean).join(' / ') || '—'}</td>
                  <td><Evidence lines={s.evidence} /></td>
                </tr>
              ))}
            </tbody>
          </table>
          {subnets.length > shown && (
            <button type="button" className="btn btn-small" onClick={() => setShown(shown + 300)}>
              Show more ({subnets.length - shown} hidden)
            </button>
          )}
        </div>
      )}
    </section>
  );
}

export function AliasesTable({ aliases }: { aliases: AliasSet[] }) {
  const [shown, setShown] = useState(300);
  return (
    <section className="card section-gap" data-testid="enterprise-aliases">
      <h2>Routers (alias sets) <EpistemicBadge status="inferred" showLabel /></h2>
      {aliases.length === 0 ? (
        <p className="muted">No alias sets resolved.</p>
      ) : (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th scope="col">Addresses</th>
                <th scope="col">Methods</th>
                <th scope="col">Confidence</th>
                <th scope="col">Name</th>
                <th scope="col">Evidence</th>
              </tr>
            </thead>
            <tbody>
              {aliases.slice(0, shown).map((a) => (
                <tr key={a.id}>
                  <td className="mono">{a.addresses.join(', ')}</td>
                  <td>{methods(a.methods)}</td>
                  <td>
                    {pct(a.confidence)} <EpistemicBadge status={a.epistemic} confidence={a.confidence} />
                  </td>
                  <td>{a.name ?? '—'}</td>
                  <td><Evidence lines={a.evidence} /></td>
                </tr>
              ))}
            </tbody>
          </table>
          {aliases.length > shown && (
            <button type="button" className="btn btn-small" onClick={() => setShown(shown + 300)}>
              Show more ({aliases.length - shown} hidden)
            </button>
          )}
        </div>
      )}
    </section>
  );
}

export function IpIdSection({ counters }: { counters: EnterpriseReport['ipid_counters'] }) {
  const entries = Object.entries(counters);
  const tally: Record<string, number> = {};
  for (const [, c] of entries) tally[c] = (tally[c] ?? 0) + 1;
  return (
    <details className="card section-gap" data-testid="enterprise-ipid">
      <summary>IP-ID counter diagnostics ({entries.length} addresses)</summary>
      {entries.length === 0 ? (
        <p className="muted small">No IP-ID samples (needs passive capture).</p>
      ) : (
        <>
          <p className="small">
            {Object.entries(tally).map(([c, n]) => (
              <span key={c} className="chip">
                {COUNTER_LABELS[c] ?? c}: {n}
              </span>
            ))}
          </p>
          <div className="table-wrap" style={{ maxHeight: 300, overflow: 'auto' }}>
            <table className="table">
              <thead>
                <tr><th scope="col">Address</th><th scope="col">Counter</th></tr>
              </thead>
              <tbody>
                {entries.slice(0, 500).map(([a, c]) => (
                  <tr key={a}><td className="mono">{a}</td><td>{COUNTER_LABELS[c] ?? c}</td></tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </details>
  );
}

export function NotesList({ notes }: { notes: string[] }) {
  if (notes.length === 0) return null;
  return (
    <section className="section-gap" data-testid="enterprise-notes">
      {notes.map((n, i) => (
        <p key={i} className="banner banner-info small">
          {redactHw(n)}
        </p>
      ))}
    </section>
  );
}

// ---------------------------------------------------------------- what-if

export function WhatIfPanel({
  networkId,
  graph,
  selected,
  onToggle,
  onClear,
  onResult,
}: {
  networkId: string | undefined;
  graph: L3Graph;
  selected: string[];
  onToggle: (id: string) => void;
  onClear: () => void;
  onResult: (r: WhatIfResult | null) => void;
}) {
  const [q, setQ] = useState('');
  const sim = useWhatIf(networkId);
  const labels = new Map(graph.nodes.map((n) => [n.id, n.label]));
  const needle = q.trim().toLowerCase();
  const matches = needle
    ? graph.nodes
        .filter((n) => n.kind !== 'observer' && (n.label.toLowerCase().includes(needle) || n.id.toLowerCase().includes(needle) || n.addresses.some((a) => a.includes(needle))))
        .slice(0, 20)
    : [];
  const r = sim.data;
  const name = (id: string) => labels.get(id) ?? id;
  return (
    <section className="card section-gap" data-testid="enterprise-whatif">
      <h2>What-if: remove nodes <EpistemicBadge status="simulated" showLabel /></h2>
      <p className="small muted">
        Select nodes in the graph or search below, then simulate their failure. The result is a model of the inferred L3
        graph, not a claim about reality.
      </p>
      <label className="small">
        Search nodes{' '}
        <input type="search" value={q} onChange={(e) => setQ(e.target.value)} placeholder="label, id or address" aria-label="Search nodes" />
      </label>
      {matches.length > 0 && (
        <ul className="small" data-testid="whatif-matches">
          {matches.map((n) => (
            <li key={n.id}>
              <label>
                <input type="checkbox" checked={selected.includes(n.id)} onChange={() => onToggle(n.id)} /> {n.label}{' '}
                <span className="muted mono">{n.id}</span>
              </label>
            </li>
          ))}
        </ul>
      )}
      <p className="small" data-testid="whatif-selected">
        Selected ({selected.length}):{' '}
        {selected.length === 0 ? <span className="muted">none</span> : selected.map((id) => (
          <button key={id} type="button" className="chip" title="Remove from selection" onClick={() => onToggle(id)}>
            {name(id)} ×
          </button>
        ))}
      </p>
      <button
        type="button"
        className="btn btn-primary"
        disabled={selected.length === 0 || sim.isPending}
        onClick={() =>
          sim.mutate({ remove_nodes: selected, remove_edges: [] }, { onSuccess: (res) => onResult(res) })
        }
      >
        {sim.isPending ? 'Simulating…' : 'Simulate removal'}
      </button>{' '}
      <button
        type="button"
        className="btn"
        disabled={selected.length === 0 && !r}
        onClick={() => {
          onClear();
          sim.reset();
          onResult(null);
        }}
      >
        Clear
      </button>
      {sim.isError && <ActionError error={sim.error} action="What-if failed" />}
      {r && (
        <div data-testid="whatif-result" className="section-gap">
          <p>
            <EpistemicBadge status="simulated" showLabel /> Removing {r.request.remove_nodes.length} node
            {r.request.remove_nodes.length === 1 ? '' : 's'}:
          </p>
          <div className="grid">
            <div className="card"><h3>Subnets cut off</h3><p className="big" data-testid="wi-subnets">{n0(r.cut_off_subnets)}</p></div>
            <div className="card"><h3>Hosts cut off</h3><p className="big" data-testid="wi-hosts">{n0(r.cut_off_hosts)}</p></div>
            <div className="card"><h3>Hosts still reachable</h3><p className="big" data-testid="wi-share">{pct(r.reachable_share)}</p></div>
          </div>
          <h3>New single points of failure</h3>
          {r.new_articulation.length === 0 ? (
            <p className="muted small">None.</p>
          ) : (
            <ul className="small" data-testid="wi-articulation">
              {r.new_articulation.map((id) => <li key={id}>{name(id)} <span className="muted mono">{id}</span></li>)}
            </ul>
          )}
          {r.cut_off.length > 0 && (
            <details>
              <summary>{r.cut_off.length} nodes cut off</summary>
              <ul className="small">{r.cut_off.slice(0, 200).map((id) => <li key={id}>{name(id)}</li>)}</ul>
            </details>
          )}
          {r.notes.map((n, i) => <p key={i} className="small muted">{redactHw(n)}</p>)}
        </div>
      )}
    </section>
  );
}
