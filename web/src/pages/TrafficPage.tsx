import { useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { networkName, pickCurrentNetwork, useNetworks } from '../api/networks';
import { ApiProblem } from '../api/problem';
import { PERIODS, useReconciliation, useTraffic } from '../api/traffic';
import { ErrorNote, Loading } from '../components/QueryState';
import { CaptureBar } from '../features/traffic/CaptureBar';
import { CensusPanel } from '../features/traffic/CensusPanel';
import { DnsPanel } from '../features/traffic/DnsPanel';
import {
  AppsTable,
  BandsPanel,
  FlowsTable,
  ProtocolBars,
  ReconciliationCard,
  RemotesTable,
} from '../features/traffic/TrafficCards';
import { PRIVACY_NOTE } from '../features/traffic/traffic';
import { formatDateTime } from '../features/sessions/format';

const TABS = [
  { id: 'overview', label: 'Overview' },
  { id: 'dns', label: 'DNS' },
  { id: 'heard', label: 'Heard on the network' },
] as const;
type TabId = (typeof TABS)[number]['id'];

function isTab(v: string | null): v is TabId {
  return TABS.some((t) => t.id === v);
}

export const DEFAULT_MINUTES = 60;

/** /traffic — passive capture: own traffic, broadcast census, DNS (plan M4, Phase 7). */
export function TrafficPage() {
  const networks = useNetworks();
  const [networkSel, setNetworkSel] = useState<string | null>(null);
  const [minutes, setMinutes] = useState(DEFAULT_MINUTES);
  const [params, setParams] = useSearchParams();
  const tabParam = params.get('tab');
  const tab: TabId = isTab(tabParam) ? tabParam : 'overview';
  const items = networks.data?.items ?? [];
  const networkId = networkSel ?? pickCurrentNetwork(items)?.id;

  return (
    <section className="page">
      <header className="page-header">
        <h1>Traffic</h1>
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
        What this computer hears on its own network adapter: its own traffic, and what other devices
        broadcast to everyone.{' '}
        <span data-testid="privacy-note">{PRIVACY_NOTE}</span>
      </p>

      <CaptureBar />

      <div className="actions infra-actions section-gap">
        <label className="small">
          Period{' '}
          <select aria-label="Period" value={minutes} onChange={(e) => setMinutes(Number(e.target.value))}>
            {PERIODS.map((p) => (
              <option key={p.minutes} value={p.minutes}>
                last {p.label}
              </option>
            ))}
          </select>
        </label>
      </div>

      {networks.isPending ? (
        <Loading what="networks" />
      ) : networks.isError ? (
        <ErrorNote error={networks.error} what="networks" />
      ) : networkId === undefined ? (
        <p className="muted">No network observed yet — start an observation session first.</p>
      ) : (
        <>
          <div className="tabs" role="tablist" aria-label="Traffic sections">
            {TABS.map((t) => (
              <button
                key={t.id}
                type="button"
                role="tab"
                id={`tab-${t.id}`}
                aria-selected={tab === t.id}
                aria-controls={`panel-${t.id}`}
                className={tab === t.id ? 'tab active' : 'tab'}
                onClick={() => setParams({ tab: t.id }, { replace: true })}
              >
                {t.label}
              </button>
            ))}
          </div>
          <div className="card tab-panel" role="tabpanel" id={`panel-${tab}`} aria-labelledby={`tab-${tab}`}>
            {tab === 'overview' && <OverviewPanel networkId={networkId} minutes={minutes} />}
            {tab === 'dns' && <DnsPanel networkId={networkId} minutes={minutes} />}
            {tab === 'heard' && <CensusPanel networkId={networkId} minutes={minutes} />}
          </div>
        </>
      )}
    </section>
  );
}

function OverviewPanel({ networkId, minutes }: { networkId: string; minutes: number }) {
  const traffic = useTraffic(networkId, minutes);
  const rec = useReconciliation();
  const notFound = traffic.error instanceof ApiProblem && traffic.error.status === 404;
  const recNotFound = rec.error instanceof ApiProblem && rec.error.status === 404;
  const data = traffic.data;

  return (
    <>
      {/* The three bands are always shown, even without data (plan M4). */}
      <BandsPanel totals={data?.totals ?? null} unknownNote={data?.unknown_band_note ?? null} />

      {traffic.isPending ? (
        <Loading what="traffic" />
      ) : notFound ? (
        <p className="muted" data-testid="traffic-empty">
          No capture data for this period. Start capture above, or pick a longer period.
        </p>
      ) : traffic.isError ? (
        <ErrorNote error={traffic.error} what="traffic" />
      ) : data ? (
        <>
          <p className="small muted">
            {formatDateTime(data.start)} – {formatDateTime(data.end)} · {data.windows} capture window
            {data.windows === 1 ? '' : 's'}
          </p>
          <section className="section-gap" aria-labelledby="proto-h">
            <h2 id="proto-h">Protocols</h2>
            <ProtocolBars byProtocol={data.totals.by_protocol} />
          </section>
          <section className="section-gap" aria-labelledby="apps-h">
            <h2 id="apps-h">Programs</h2>
            <AppsTable apps={data.apps} />
          </section>
          <section className="section-gap" aria-labelledby="remotes-h">
            <h2 id="remotes-h">Destinations</h2>
            <RemotesTable remotes={data.remotes} />
          </section>
          <section className="section-gap" aria-labelledby="flows-h">
            <h2 id="flows-h">Flows</h2>
            <FlowsTable flows={data.flows} />
          </section>
        </>
      ) : null}

      <div className="section-gap">
        {rec.isPending ? (
          <Loading what="the capture check" />
        ) : recNotFound ? null : rec.isError ? (
          <ErrorNote error={rec.error} what="the capture check" />
        ) : (
          <ReconciliationCard rec={rec.data} />
        )}
      </div>
    </>
  );
}
