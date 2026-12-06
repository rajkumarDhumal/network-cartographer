import { useEffect, useState } from 'react';
import { ApiProblem } from '../../api/problem';
import { useTrafficDns } from '../../api/traffic';
import type { DnsObservation } from '../../api/types';
import { EpistemicBadge } from '../../components/EpistemicBadge';
import { ErrorNote, Loading } from '../../components/QueryState';
import { formatDateTime } from '../sessions/format';
import { DOH_NOTE } from './traffic';

/** Delay between the last keystroke and the search request. */
export const DNS_SEARCH_DEBOUNCE_MS = 250;

function useDebounced<T>(value: T, ms: number): T {
  const [v, setV] = useState(value);
  useEffect(() => {
    const t = setTimeout(() => setV(value), ms);
    return () => clearTimeout(t);
  }, [value, ms]);
  return v;
}

/** Traffic → DNS tab: plaintext DNS lookups of this computer, searchable by name. */
export function DnsPanel({ networkId, minutes }: { networkId: string; minutes: number }) {
  const [input, setInput] = useState('');
  const q = useDebounced(input, DNS_SEARCH_DEBOUNCE_MS);
  const dns = useTrafficDns(networkId, minutes, q);
  const notFound = dns.error instanceof ApiProblem && dns.error.status === 404;
  return (
    <section aria-labelledby="dns-h">
      <h2 id="dns-h">DNS lookups</h2>
      <p className="banner banner-info small" data-testid="doh-note">
        {DOH_NOTE}
      </p>
      <label className="small">
        Search names{' '}
        <input
          type="search"
          aria-label="Search DNS names"
          value={input}
          placeholder="e.g. example.com"
          onChange={(e) => setInput(e.target.value)}
        />
      </label>
      {dns.isPending ? (
        <Loading what="DNS lookups" />
      ) : notFound ? (
        <p className="muted">No DNS lookups recorded in this period.</p>
      ) : dns.isError ? (
        <ErrorNote error={dns.error} what="DNS lookups" />
      ) : (
        <DnsTable items={dns.data.items} filtered={q.trim() !== ''} />
      )}
    </section>
  );
}

export function DnsTable({ items, filtered }: { items: DnsObservation[]; filtered: boolean }) {
  if (items.length === 0) {
    return <p className="muted">{filtered ? 'No lookups match this search.' : 'No DNS lookups recorded in this period.'}</p>;
  }
  return (
    <div className="table-wrap">
      <table className="table">
        <caption className="small muted">
          <EpistemicBadge status="observed" /> {items.length} lookup{items.length === 1 ? '' : 's'}, newest first
          {items.length >= 500 && ' (first 500 shown)'}
        </caption>
        <thead>
          <tr>
            <th scope="col">Time</th>
            <th scope="col">Name</th>
            <th scope="col">Type</th>
            <th scope="col">Result</th>
            <th scope="col">Answers</th>
            <th scope="col">Latency</th>
            <th scope="col">Server</th>
          </tr>
        </thead>
        <tbody>
          {items.map((d, i) => (
            <tr key={`${d.at}-${d.qname}-${d.qtype}-${i}`} data-testid="dns-row">
              <td className="small">{formatDateTime(d.at)}</td>
              <td className="mono small">{d.qname}</td>
              <td>{d.qtype}</td>
              <td>
                {d.rcode === null ? (
                  <span className="muted">no response seen</span>
                ) : d.rcode === 'NOERROR' ? (
                  d.rcode
                ) : (
                  <span className="tag tag-warn">{d.rcode}</span>
                )}
              </td>
              <td className="mono small">{d.answers.length ? d.answers.join(', ') : '—'}</td>
              <td className="small">
                {d.latency_ms !== null
                  ? `${d.latency_ms.toLocaleString(undefined, { maximumFractionDigits: 1 })} ms`
                  : '—'}
              </td>
              <td className="mono small">{d.server}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
