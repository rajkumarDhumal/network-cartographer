import { HwAddr } from '../../components/HwAddr';
import { redactHw } from '../intelligence/intelligence';
import { Link } from 'react-router-dom';
import type { DeviceSummary } from '../../api/types';
import { EpistemicBadge } from '../../components/EpistemicBadge';
import { RandomizedPill } from '../sessions/SnapshotView';
import { formatDateTime } from '../sessions/format';
import { DeviceClassLabel } from './DeviceClass';
import { MethodChip } from './MethodChip';

export const IDENTITY_NOTE =
  'Device identity is a reversible hypothesis; randomized MACs prevent vendor lookup.';

/** The device page is the owner-only view: it shows full hardware addresses, which every list view redacts. */
export const OWNER_ONLY_NOTE =
  'Owner-only view: full hardware addresses are shown here. Lists, maps and findings show only the vendor prefix; avoid sharing screenshots of this page.';

export function DevicesTable({ devices }: { devices: DeviceSummary[] }) {
  if (devices.length === 0) return <p className="muted">No devices match.</p>;
  return (
    <div className="table-wrap">
      <table className="table">
        <caption className="small muted">
          <EpistemicBadge status="inferred" /> {devices.length} device{devices.length === 1 ? '' : 's'} —
          each row groups identifiers believed to belong to one device
        </caption>
        <thead>
          <tr>
            <th scope="col">Name</th>
            <th scope="col">Type</th>
            <th scope="col">IP</th>
            <th scope="col">MAC</th>
            <th scope="col">Names</th>
            <th scope="col">Services</th>
            <th scope="col">Seen by</th>
            <th scope="col">Last seen</th>
          </tr>
        </thead>
        <tbody>
          {devices.map((d) => (
            <tr key={d.id}>
              <td>
                <Link to={`/devices/${encodeURIComponent(d.id)}`}>{redactHw(d.display_name)}</Link>
                {d.status !== 'active' && (
                  <>
                    {' '}
                    <span className="tag tag-info">{d.status}</span>
                  </>
                )}
                <div className="small muted" data-testid="vendor">
                  {d.vendor ?? (d.mac_randomized ? 'vendor unknown (randomized MAC)' : 'vendor unknown')}
                </div>
              </td>
              <td>
                <DeviceClassLabel fingerprint={d.fingerprint ?? null} />
              </td>
              <td className="mono">{d.current_ip ?? <span className="muted">—</span>}</td>
              <td>
                {d.mac ? <HwAddr value={d.mac} /> : <span className="muted">—</span>}
                {d.mac_randomized && (
                  <>
                    {' '}
                    <RandomizedPill />
                  </>
                )}
              </td>
              <td>{d.names.length ? redactHw(d.names.join(', ')) : <span className="muted">—</span>}</td>
              <td data-testid="services-count">{d.services.length}</td>
              <td>
                {d.seen_by.map((m) => (
                  <MethodChip key={m} method={m} />
                ))}
              </td>
              <td>
                <time dateTime={d.last_seen}>{formatDateTime(d.last_seen)}</time>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
