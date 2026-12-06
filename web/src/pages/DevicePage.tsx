import { useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { useDevice, useLabelDevice } from '../api/devices';
import type { DeviceDetail, Epistemic, Identifier, Sighting } from '../api/types';
import { EpistemicBadge } from '../components/EpistemicBadge';
import { ActionError, ErrorNote, Loading } from '../components/QueryState';
import { DeviceClassLabel, IdentificationSection } from '../features/devices/DeviceClass';
import { IDENTITY_NOTE, OWNER_ONLY_NOTE } from '../features/devices/DevicesTable';
import { MethodChip } from '../features/devices/MethodChip';
import { RandomizedPill } from '../features/sessions/SnapshotView';
import { formatDateTime } from '../features/sessions/format';

/** mac/ip identifiers are measured directly; other links with confidence < 1 are inferred. */
export function identifierStatus(id: Identifier): Epistemic {
  const kind = id.kind.toLowerCase();
  if (kind === 'mac' || kind === 'ip' || kind === 'ipv4' || kind === 'ipv6') return 'observed';
  return id.confidence < 1 ? 'inferred' : 'observed';
}

export function sortSightings(s: Sighting[]): Sighting[] {
  return [...s].sort((a, b) => Date.parse(b.at) - Date.parse(a.at));
}

/** /devices/:id */
export function DevicePage() {
  const { id = '' } = useParams();
  const q = useDevice(id);
  return (
    <section className="page">
      <p className="small">
        <Link to="/devices">← Devices</Link>
      </p>
      {q.isPending ? (
        <Loading what="device" />
      ) : q.isError ? (
        <ErrorNote error={q.error} what="device" />
      ) : (
        <DeviceView device={q.data} />
      )}
    </section>
  );
}

function DeviceView({ device }: { device: DeviceDetail }) {
  const attrs = Object.entries(device.attributes);
  return (
    <>
      <header className="page-header">
        <h1>{device.display_name}</h1>
        {device.status !== 'active' && <span className="tag tag-info">{device.status}</span>}
      </header>
      <p className="banner banner-info small">{IDENTITY_NOTE}</p>
      <p className="small muted" data-testid="owner-only-note">{OWNER_ONLY_NOTE}</p>

      <div className="grid">
        <section className="card" aria-labelledby="dev-summary-h">
          <h2 id="dev-summary-h">Summary</h2>
          <dl className="kv">
            <dt>IP</dt>
            <dd className="mono">{device.current_ip ?? '—'}</dd>
            <dt>MAC</dt>
            <dd>
              <span className="mono">{device.mac ?? '—'}</span>
              {device.mac_randomized && (
                <>
                  {' '}
                  <RandomizedPill />
                </>
              )}
            </dd>
            <dt>Type</dt>
            <dd>
              <DeviceClassLabel fingerprint={device.fingerprint ?? null} />
            </dd>
            <dt>Vendor</dt>
            <dd>{device.vendor ?? <span className="muted">{device.mac_randomized ? 'unknown (randomized MAC)' : 'unknown'}</span>}</dd>
            <dt>Names</dt>
            <dd>{device.names.join(', ') || '—'}</dd>
            <dt>Services</dt>
            <dd>{device.services.join(', ') || '—'}</dd>
            <dt>Seen by</dt>
            <dd>
              {device.seen_by.map((m) => (
                <MethodChip key={m} method={m} />
              ))}
            </dd>
            <dt>First seen</dt>
            <dd>{formatDateTime(device.first_seen)}</dd>
            <dt>Last seen</dt>
            <dd>{formatDateTime(device.last_seen)}</dd>
          </dl>
        </section>
        <LabelEditor device={device} />
      </div>

      <IdentificationSection fingerprint={device.fingerprint ?? null} />

      <section className="card" aria-labelledby="dev-ids-h">
        <h2 id="dev-ids-h">Identifiers</h2>
        {device.identifiers.length === 0 ? (
          <p className="muted">No identifiers recorded.</p>
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th scope="col">Kind</th>
                  <th scope="col">Value</th>
                  <th scope="col">Confidence</th>
                  <th scope="col">First seen</th>
                  <th scope="col">Last seen</th>
                </tr>
              </thead>
              <tbody>
                {device.identifiers.map((i) => {
                  const status = identifierStatus(i);
                  return (
                    <tr key={`${i.kind}-${i.value}`}>
                      <td>{i.kind}</td>
                      <td className="mono">{i.value}</td>
                      <td>
                        <EpistemicBadge status={status} confidence={status === 'inferred' ? i.confidence : undefined} />{' '}
                        {Math.round(i.confidence * 100)}%
                      </td>
                      <td>{formatDateTime(i.first_seen)}</td>
                      <td>{formatDateTime(i.last_seen)}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {attrs.length > 0 && (
        <section className="card section-gap" aria-labelledby="dev-attrs-h">
          <h2 id="dev-attrs-h">Attributes</h2>
          <dl className="kv">
            {attrs.map(([k, v]) => (
              <div key={k} className="kv-row">
                <dt>{k}</dt>
                <dd>{v}</dd>
              </div>
            ))}
          </dl>
        </section>
      )}

      <section className="card section-gap" aria-labelledby="dev-sightings-h">
        <h2 id="dev-sightings-h">Sightings</h2>
        {device.sightings.length === 0 ? (
          <p className="muted">No sightings recorded.</p>
        ) : (
          <ol className="timeline">
            {sortSightings(device.sightings).map((s, idx) => (
              <li key={`${s.at}-${s.method}-${idx}`} className="timeline-item">
                <time dateTime={s.at} className="small muted">
                  {formatDateTime(s.at)}
                </time>
                <MethodChip method={s.method} /> <span className={`outcome outcome-${s.outcome}`}>{s.outcome}</span>{' '}
                <span className="mono">{s.ip}</span>
                {s.rtt_us !== null && <span className="muted"> · {(s.rtt_us / 1000).toFixed(1)} ms</span>}
              </li>
            ))}
          </ol>
        )}
      </section>
    </>
  );
}

function LabelEditor({ device }: { device: DeviceDetail }) {
  const [value, setValue] = useState(device.label ?? '');
  const save = useLabelDevice(device.id);
  return (
    <section className="card" aria-labelledby="dev-label-h">
      <h2 id="dev-label-h">Your label</h2>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          save.mutate(value.trim() === '' ? null : value.trim());
        }}
      >
        <div className="toolbar">
          <input
            aria-label="Device label"
            value={value}
            maxLength={100}
            placeholder="e.g. Living-room TV"
            onChange={(e) => setValue(e.target.value)}
          />
          <button type="submit" className="btn btn-primary" disabled={save.isPending}>
            {save.isPending ? 'Saving…' : 'Save'}
          </button>
          {device.label && (
            <button
              type="button"
              className="btn"
              disabled={save.isPending}
              onClick={() => {
                setValue('');
                save.mutate(null);
              }}
            >
              Clear
            </button>
          )}
        </div>
      </form>
      <p className="small muted">Labels are yours only; they override the inferred display name.</p>
      {save.isSuccess && <p className="small">Saved.</p>}
      {save.isError && <ActionError error={save.error} action="Could not save label" />}
    </section>
  );
}
