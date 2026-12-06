import { HwAddr } from '../../components/HwAddr';
import type { Neighbor } from '../../api/types';
import { EpistemicBadge } from '../../components/EpistemicBadge';
import { RandomizedPill } from './SnapshotView';
import { formatDateTime } from './format';

export const NEIGHBORS_NOTE =
  'Neighbour cache lists only devices this computer recently talked to — not a full inventory (discovery arrives in Phase 3).';

export function NeighborsTable({ neighbors }: { neighbors: Neighbor[] }) {
  return (
    <>
      <p className="banner banner-info small">{NEIGHBORS_NOTE}</p>
      {neighbors.length === 0 ? (
        <p className="muted">The neighbour cache is empty.</p>
      ) : (
        <div className="table-wrap">
          <table className="table">
            <caption className="small muted">
              <EpistemicBadge status="observed" /> {neighbors.length} entries read from this
              computer's neighbour (ARP/NDP) cache
            </caption>
            <thead>
              <tr>
                <th scope="col">IP</th>
                <th scope="col">MAC</th>
                <th scope="col">State</th>
                <th scope="col">Last seen</th>
              </tr>
            </thead>
            <tbody>
              {neighbors.map((n) => (
                <tr key={`${n.ip}-${n.mac ?? ''}`}>
                  <td className="mono">{n.ip}</td>
                  <td>
                    {n.mac ? <HwAddr value={n.mac} /> : <span className="muted">—</span>}
                    {n.mac_randomized && (
                      <>
                        {' '}
                        <RandomizedPill />
                      </>
                    )}
                  </td>
                  <td>{n.state}</td>
                  <td>
                    <time dateTime={n.last_seen}>{formatDateTime(n.last_seen)}</time>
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
