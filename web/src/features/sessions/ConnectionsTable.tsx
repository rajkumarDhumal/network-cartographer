import { useId, useMemo, useState } from 'react';
import type { Connection } from '../../api/types';
import { EpistemicBadge } from '../../components/EpistemicBadge';

export const CONNECTIONS_NOTE = "Your own computer's connections only.";

export function filterConnections(conns: Connection[], query: string): Connection[] {
  const q = query.trim().toLowerCase();
  if (!q) return conns;
  return conns.filter(
    (c) =>
      (c.process ?? '').toLowerCase().includes(q) ||
      (c.remote ?? '').toLowerCase().includes(q) ||
      String(c.pid) === q,
  );
}

export function ConnectionsTable({ connections }: { connections: Connection[] }) {
  const [query, setQuery] = useState('');
  const filterId = useId();
  const rows = useMemo(() => filterConnections(connections, query), [connections, query]);

  return (
    <>
      <p className="banner banner-info small">{CONNECTIONS_NOTE}</p>
      <div className="toolbar">
        <label htmlFor={filterId}>Filter</label>
        <input
          id={filterId}
          type="search"
          placeholder="Process or remote address"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
        />
        <span className="muted small" aria-live="polite">
          {rows.length} of {connections.length}
        </span>
      </div>
      {rows.length === 0 ? (
        <p className="muted">
          {connections.length === 0 ? 'No open connections.' : 'No connections match the filter.'}
        </p>
      ) : (
        <div className="table-wrap">
          <table className="table">
            <caption className="small muted">
              <EpistemicBadge status="observed" /> Read from this computer's socket table
            </caption>
            <thead>
              <tr>
                <th scope="col">Proto</th>
                <th scope="col">Local</th>
                <th scope="col">Remote</th>
                <th scope="col">State</th>
                <th scope="col">Process</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((c, i) => (
                <tr key={`${c.proto}-${c.local}-${c.remote ?? ''}-${c.pid}-${i}`}>
                  <td className="mono">{c.proto.toUpperCase()}</td>
                  <td className="mono">{c.local}</td>
                  <td className="mono">{c.remote ?? <span className="muted">—</span>}</td>
                  <td>{c.state ?? <span className="muted">—</span>}</td>
                  <td>
                    {c.process ?? <span className="muted">unknown</span>}{' '}
                    <span className="muted small">pid {c.pid}</span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}
