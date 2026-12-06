import { useState } from 'react';
import { formatBytes, formatCount } from '../../api/traffic';
import type { AppUsage, Counter, FlowRecord, Reconciliation, RemoteUsage, TrafficTotals } from '../../api/types';
import { EpistemicBadge } from '../../components/EpistemicBadge';
import { formatDateTime } from '../sessions/format';
import {
  OTHER_UNICAST_EXPLANATION,
  UNKNOWN_BAND_FALLBACK,
  UNKNOWN_PROCESS,
  UNKNOWN_PROCESS_TITLE,
  coverageText,
  flowBytes,
  isUnknownProcess,
  protocolLabel,
  protocolRows,
  sortFlows,
  type SortDir,
} from './traffic';

function CounterValues({ counter }: { counter: Counter }) {
  return (
    <p className="band-value" data-testid="band-value">
      <strong>{formatBytes(counter.bytes)}</strong>{' '}
      <span className="muted">· {formatCount(counter.packets)} packets</span>
    </p>
  );
}

/**
 * The three visibility bands (plan M4). `totals` is null when the period has no capture data:
 * the observed bands then say so instead of showing zeros. The unknown band never shows numbers.
 */
export function BandsPanel({ totals, unknownNote }: { totals: TrafficTotals | null; unknownNote: string | null }) {
  return (
    <section aria-labelledby="bands-h">
      <h2 id="bands-h">What this computer can see</h2>
      <div className="grid bands">
        <article className="card band" data-testid="band-own">
          <h3>
            Your own traffic <EpistemicBadge status="observed" />
          </h3>
          {totals ? <CounterValues counter={totals.own_unicast} /> : <p className="muted">No capture data in this period.</p>}
          <p className="small muted">Everything this computer sent or received directly.</p>
        </article>
        <article className="card band" data-testid="band-broadcast">
          <h3>
            Broadcast &amp; multicast from the network <EpistemicBadge status="observed" />
          </h3>
          {totals ? (
            <CounterValues counter={totals.broadcast_multicast} />
          ) : (
            <p className="muted">No capture data in this period.</p>
          )}
          <p className="small muted">What devices announce to everyone (ARP, mDNS, SSDP, DHCP, …).</p>
        </article>
        <article className="card band band-unknown" data-testid="band-unknown">
          <h3>
            Other devices' private traffic <EpistemicBadge status="unknown" />
          </h3>
          <p>
            <strong>Unknown</strong> — not visible from this computer.
          </p>
          <p className="small" data-testid="unknown-band-note">
            {unknownNote ?? UNKNOWN_BAND_FALLBACK}
          </p>
        </article>
      </div>
      {totals && totals.other_unicast.packets > 0 && (
        <p className="banner banner-info small" data-testid="band-other-unicast">
          <EpistemicBadge status="observed" /> Also heard: {formatBytes(totals.other_unicast.bytes)} (
          {formatCount(totals.other_unicast.packets)} packets) of other devices' unicast. {OTHER_UNICAST_EXPLANATION}
        </p>
      )}
    </section>
  );
}

export function ProtocolBars({ byProtocol }: { byProtocol: Record<string, Counter> }) {
  const rows = protocolRows(byProtocol);
  if (rows.length === 0) return <p className="muted">No packets in this period.</p>;
  return (
    <ul className="dist-bars proto-bars" aria-label="Protocol distribution by bytes">
      {rows.map((r) => (
        <li key={r.protocol} className="dist-row proto-row" data-testid="proto-row">
          <span className="mono small">{protocolLabel(r.protocol)}</span>
          <span className="chan-track" aria-hidden="true">
            <span className="chan-bar" style={{ width: `${r.width}%` }} />
          </span>
          <span className="small muted">
            {formatBytes(r.bytes)} · {formatCount(r.packets)} pkts
          </span>
        </li>
      ))}
    </ul>
  );
}

function ProcessCell({ process }: { process: string | null }) {
  if (isUnknownProcess(process)) {
    return (
      <span className="muted" title={UNKNOWN_PROCESS_TITLE}>
        {UNKNOWN_PROCESS}
      </span>
    );
  }
  return <>{process}</>;
}

export function AppsTable({ apps }: { apps: AppUsage[] }) {
  if (apps.length === 0) return <p className="muted">No per-app traffic in this period.</p>;
  return (
    <div className="table-wrap">
      <table className="table">
        <caption className="small muted">
          <EpistemicBadge status="observed" /> Programs on this computer, matched to flows by local port
        </caption>
        <thead>
          <tr>
            <th scope="col">Program</th>
            <th scope="col">PIDs</th>
            <th scope="col">Flows</th>
            <th scope="col">↑ Sent</th>
            <th scope="col">↓ Received</th>
            <th scope="col">Top destinations</th>
          </tr>
        </thead>
        <tbody>
          {apps.map((a, i) => (
            <tr key={`${a.process}-${i}`} data-testid="app-row">
              <td>
                <ProcessCell process={a.process} />
              </td>
              <td className="mono small">{a.pids.length ? a.pids.join(', ') : '—'}</td>
              <td>{formatCount(a.flows)}</td>
              <td>{formatBytes(a.bytes_out)}</td>
              <td>{formatBytes(a.bytes_in)}</td>
              <td className="mono small">{a.top_remotes.join(', ') || '—'}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function RemotesTable({ remotes }: { remotes: RemoteUsage[] }) {
  if (remotes.length === 0) return <p className="muted">No destinations in this period.</p>;
  return (
    <div className="table-wrap">
      <table className="table">
        <caption className="small muted">
          <EpistemicBadge status="observed" /> Addresses this computer talked to; names from its own DNS lookups.
          Network operator and country come from the offline ASN database{' '}
          <span className="tag tag-external">external data</span>
        </caption>
        <thead>
          <tr>
            <th scope="col">Address</th>
            <th scope="col">Names resolved</th>
            <th scope="col">Network (ASN)</th>
            <th scope="col">Country</th>
            <th scope="col">Flows</th>
            <th scope="col">↑ Sent</th>
            <th scope="col">↓ Received</th>
          </tr>
        </thead>
        <tbody>
          {remotes.map((r) => (
            <tr key={r.ip} data-testid="remote-row">
              <td className="mono">{r.ip}</td>
              <td className="small">{r.names.length ? r.names.join(', ') : <span className="muted">—</span>}</td>
              <td className="small">{r.asn ?? <span className="muted">unknown</span>}</td>
              <td>{r.country ?? <span className="muted">—</span>}</td>
              <td>{formatCount(r.flows)}</td>
              <td>{formatBytes(r.bytes_out)}</td>
              <td>{formatBytes(r.bytes_in)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function FlowsTable({ flows }: { flows: FlowRecord[] }) {
  const [dir, setDir] = useState<SortDir>('desc');
  if (flows.length === 0) return <p className="muted">No flows in this period.</p>;
  const sorted = sortFlows(flows, dir);
  return (
    <div className="table-wrap">
      <table className="table">
        <caption className="small muted">
          <EpistemicBadge status="observed" /> Top {flows.length} flow{flows.length === 1 ? '' : 's'} of this
          computer. The service is a guess from the port number.
        </caption>
        <thead>
          <tr>
            <th scope="col">Protocol</th>
            <th scope="col">Local</th>
            <th scope="col">Remote</th>
            <th scope="col">Service (guess)</th>
            <th scope="col">Program</th>
            <th scope="col">Packets ↑/↓</th>
            <th scope="col" aria-sort={dir === 'desc' ? 'descending' : 'ascending'}>
              <button
                type="button"
                className="th-sort"
                onClick={() => setDir((d) => (d === 'desc' ? 'asc' : 'desc'))}
                aria-label={`Sort by bytes, ${dir === 'desc' ? 'ascending' : 'descending'}`}
              >
                Bytes ↑/↓ {dir === 'desc' ? '▼' : '▲'}
              </button>
            </th>
            <th scope="col">Last seen</th>
          </tr>
        </thead>
        <tbody>
          {sorted.map((f, i) => (
            <tr key={`${f.proto}-${f.local}-${f.remote}-${i}`} data-testid="flow-row" data-bytes={flowBytes(f)}>
              <td>{f.proto.toUpperCase()}</td>
              <td className="mono small">{f.local}</td>
              <td className="mono small">{f.remote}</td>
              <td>{f.app ?? <span className="muted">—</span>}</td>
              <td>
                <ProcessCell process={f.process} />
                {f.pid !== null && <span className="small muted"> (PID {f.pid})</span>}
              </td>
              <td className="small">
                {formatCount(f.packets_out)} / {formatCount(f.packets_in)}
              </td>
              <td className="small">
                {formatBytes(f.bytes_out)} / {formatBytes(f.bytes_in)}
              </td>
              <td className="small">{formatDateTime(f.last)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/** Capture vs the OS connection table (plan Phase 7 acceptance: within 5%). */
export function ReconciliationCard({ rec }: { rec: Reconciliation }) {
  return (
    <section className="card" aria-labelledby="reconcile-h" data-testid="reconciliation">
      <h2 id="reconcile-h">
        Capture check <EpistemicBadge status="observed" />
      </h2>
      <p className="small muted">
        Compares the connections Windows reports as open with the flows the capture recorded.
      </p>
      <p>
        <strong data-testid="reconcile-pct">{rec.os_connections > 0 ? coverageText(rec.coverage_pct) : '—'}</strong>{' '}
        of open connections seen by the capture ({formatCount(rec.matched)} of {formatCount(rec.os_connections)})
      </p>
      {rec.unmatched_examples.length > 0 && (
        <>
          <p className="small">Not seen by the capture, for example:</p>
          <ul className="bullets small mono">
            {rec.unmatched_examples.map((e) => (
              <li key={e}>{e}</li>
            ))}
          </ul>
        </>
      )}
      {rec.note && <p className="small muted">{rec.note}</p>}
      <p className="small muted">As of {formatDateTime(rec.at)}</p>
    </section>
  );
}
