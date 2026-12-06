import { Link } from 'react-router-dom';
import { redactMac, useMonitorStatus, useStartMonitor, useStopMonitor } from '../../api/presence';
import type {
  DeviceCount,
  LoadAttribution,
  LoadEvent,
  LoadWindow,
  MonitorStatus,
  PresenceEvent,
  PresenceEventKind,
  RadioWindow,
} from '../../api/types';
import { EpistemicBadge } from '../../components/EpistemicBadge';
import { ActionError, ErrorNote, Loading } from '../../components/QueryState';
import { formatDateTime } from '../sessions/format';
import { TimeChart } from './TimeChart';

export const LOAD_CONSENT_TEXT =
  'The household load sensor is off: it pings the first hop of your internet provider, which needs the internet-diagnostics (external lookups) setting.';

export const AID_HINT = 'hint, not identity';

export const KIND_LABEL: Record<PresenceEventKind, string> = {
  join: 'joined',
  leave: 'left',
  rejoin: 'rejoined',
};

export const ATTRIBUTION_LABEL: Record<LoadAttribution, string> = {
  this_computer: 'This computer',
  other_devices: 'Other devices',
  mixed: 'Mixed',
};

function pct(c: number): string {
  return `${Math.round(c * 100)}%`;
}

function yesNo(v: boolean | null): string {
  return v === null ? 'not yet known' : v ? 'yes' : 'no';
}

/** Monitor status + Start/Stop; 409 / 503 problems explained inline. */
export function MonitorBar({ fallback }: { fallback?: MonitorStatus }) {
  const status = useMonitorStatus();
  const start = useStartMonitor();
  const stop = useStopMonitor();
  const s = status.data ?? fallback;

  if (!s) {
    return (
      <section className="card" aria-label="Presence monitor">
        {status.isError ? <ErrorNote error={status.error} what="the monitor status" /> : <Loading what="the monitor status" />}
      </section>
    );
  }
  const running = s.radio_running || s.load_running;
  const busy = start.isPending || stop.isPending;
  return (
    <section className="card capture-bar" aria-label="Presence monitor" data-testid="monitor-bar">
      <div className="capture-row">
        <span data-testid="monitor-state">
          {running ? <span className="tag tag-ok">monitoring</span> : <span className="tag tag-info">stopped</span>}
        </span>
        <dl className="capture-stats small">
          <dt>Radio</dt>
          <dd>{s.radio_running ? `on (every ${(s.radio_interval_ms / 1000).toLocaleString()} s)` : 'off'}</dd>
          <dt>Load sensor</dt>
          <dd data-testid="monitor-load">{s.load_running ? 'on' : 'off'}</dd>
          {s.since && (
            <>
              <dt>Since</dt>
              <dd>{formatDateTime(s.since)}</dd>
            </>
          )}
          <dt>Beacons readable</dt>
          <dd>{yesNo(s.beacons_available)}</dd>
          <dt>AP reports station count</dt>
          <dd>{yesNo(s.bss_load_available)}</dd>
        </dl>
        <span className="capture-buttons">
          {running ? (
            <button type="button" className="btn" disabled={busy} onClick={() => stop.mutate()}>
              {stop.isPending ? 'Stopping…' : 'Stop monitor'}
            </button>
          ) : (
            <button type="button" className="btn btn-primary" disabled={busy} onClick={() => start.mutate()}>
              {start.isPending ? 'Starting…' : 'Start monitor'}
            </button>
          )}
        </span>
      </div>
      {!s.load_consent && (
        <p className="banner banner-info small" data-testid="load-consent-off">
          {LOAD_CONSENT_TEXT} <Link to="/settings">Turn it on in Settings</Link>.
        </p>
      )}
      {s.notes.map((n, i) => (
        <p key={i} className="banner banner-info small" data-testid="monitor-note">
          {n}
        </p>
      ))}
      {start.isError && <ActionError error={start.error} action="Could not start the monitor" />}
      {stop.isError && <ActionError error={stop.error} action="Could not stop the monitor" />}
    </section>
  );
}

/** "12–15" or "12" or null. */
export function totalRange(c: DeviceCount): string | null {
  if (c.total_low === null || c.total_high === null) return null;
  return c.total_low === c.total_high ? `${c.total_low}` : `${c.total_low}–${c.total_high}`;
}

export function DeviceCountCard({ count }: { count: DeviceCount | null }) {
  return (
    <section className="card" aria-labelledby="presence-count-h" data-testid="device-count">
      <h2 id="presence-count-h">Devices present</h2>
      {!count ? (
        <p className="muted">No device count yet — start the monitor, or run discovery on this network.</p>
      ) : (
        <>
          <dl className="kv">
            <dt>Associated to your access point</dt>
            <dd data-testid="count-associated">
              {count.associated !== null ? (
                <>
                  <strong>{count.associated}</strong> <EpistemicBadge status="observed" />{' '}
                  <span className="small muted">(includes this computer)</span>
                </>
              ) : (
                <span className="muted">the AP does not report it</span>
              )}
            </dd>
            <dt>Seen in the last 15 min</dt>
            <dd data-testid="count-seen">
              {count.seen_recently} <EpistemicBadge status="observed" />{' '}
              <span className="small muted">({count.passive_only} heard only passively)</span>
            </dd>
            <dt>Present but unseen</dt>
            <dd data-testid="count-unseen">
              {count.unseen_estimate !== null ? (
                <>
                  ≈ {count.unseen_estimate} <EpistemicBadge status="inferred" />
                </>
              ) : (
                <span className="muted">not estimated</span>
              )}
            </dd>
            <dt>Total devices (90% range)</dt>
            <dd data-testid="count-total">
              {totalRange(count) !== null ? (
                <>
                  <strong>{totalRange(count)}</strong> <EpistemicBadge status="inferred" />
                </>
              ) : (
                <span className="muted">not estimated</span>
              )}
            </dd>
            <dt>Method</dt>
            <dd className="mono small">{count.method}</dd>
          </dl>
          <p className="small muted">As of {formatDateTime(count.at)}.</p>
          {count.evidence.length > 0 && (
            <details>
              <summary className="small">Evidence</summary>
              <ul className="bullets small">
                {count.evidence.map((e, i) => (
                  <li key={i}>{e}</li>
                ))}
              </ul>
            </details>
          )}
        </>
      )}
    </section>
  );
}

const t = (iso: string) => new Date(iso).getTime();

export function RadioCharts({ radio, start, end }: { radio: RadioWindow[]; start: string; end: string }) {
  if (radio.length === 0) {
    return <p className="muted">No radio samples in this period — the monitor was not running.</p>;
  }
  const s = t(start);
  const e = t(end);
  return (
    <div className="grid ts-grid-2">
      <TimeChart
        testId="stations-chart"
        title="Stations associated to your access point"
        description={`Station count reported by the access point (BSS Load), per minute, over ${radio.length} minutes.`}
        series={[{ name: 'Stations', variant: 1, step: true, points: radio.map((w) => ({ t: t(w.end), v: w.stations_last })) }]}
        start={s}
        end={e}
        unit=""
        format={(v) => Math.round(v).toString()}
      />
      <TimeChart
        testId="utilization-chart"
        title="Channel utilisation"
        description="Mean share of airtime the access point reports as busy, per minute."
        series={[{ name: 'Utilisation', variant: 1, points: radio.map((w) => ({ t: t(w.end), v: w.utilization_mean })) }]}
        start={s}
        end={e}
        unit="%"
        yMax={100}
        format={(v) => Math.round(v).toString()}
      />
    </div>
  );
}

export function LoadChart({ load, start, end }: { load: LoadWindow[]; start: string; end: string }) {
  if (load.length === 0) return <p className="muted">No load samples in this period.</p>;
  return (
    <TimeChart
      testId="load-chart"
      title="Upstream queueing delay"
      description="Extra delay at the first internet hop per minute (median and 95th percentile); high values mean the link is saturated."
      series={[
        { name: 'Median', variant: 1, points: load.map((w) => ({ t: t(w.end), v: w.queue_median_ms })) },
        { name: '95th percentile', variant: 2, points: load.map((w) => ({ t: t(w.end), v: w.queue_p95_ms })) },
      ]}
      start={t(start)}
      end={t(end)}
      unit="ms"
    />
  );
}

/** Who the event is attributed to, without ever showing a full MAC. */
export function EventDevice({ ev }: { ev: PresenceEvent }) {
  const mac = redactMac(ev.mac);
  if (!ev.hostname && !mac) return <span className="muted">not attributed</span>;
  const label = (
    <>
      {ev.hostname && <span>{ev.hostname}</span>}
      {ev.hostname && mac && ' '}
      {mac && <span className="mono small">{mac}</span>}
    </>
  );
  return ev.device_id ? <Link to={`/devices/${encodeURIComponent(ev.device_id)}`}>{label}</Link> : label;
}

function aids(list: number[]): string {
  return list.join(', ');
}

export function PresenceEventsTable({ events }: { events: PresenceEvent[] }) {
  if (events.length === 0) return <p className="muted">No joins or leaves in this period.</p>;
  const sorted = [...events].sort((a, b) => t(b.at) - t(a.at));
  return (
    <div className="table-wrap">
      <table className="table">
        <thead>
          <tr>
            <th scope="col">Time</th>
            <th scope="col">Change</th>
            <th scope="col">Stations</th>
            <th scope="col">Device</th>
            <th scope="col">Confidence</th>
            <th scope="col">Evidence</th>
          </tr>
        </thead>
        <tbody>
          {sorted.map((ev, i) => (
            <tr key={`${ev.at}-${i}`} data-testid="presence-event">
              <td>{formatDateTime(ev.at)}</td>
              <td>
                <span className={ev.kind === 'leave' ? 'tag tag-info' : 'tag tag-ok'}>{KIND_LABEL[ev.kind] ?? ev.kind}</span>
              </td>
              <td data-testid="event-stations">
                {ev.stations_before} → {ev.stations_after}
              </td>
              <td>
                <EventDevice ev={ev} />
                {(ev.aids_added.length > 0 || ev.aids_removed.length > 0) && (
                  <div className="small muted" data-testid="event-aids">
                    AID {ev.aids_added.length > 0 && `+${aids(ev.aids_added)}`}
                    {ev.aids_added.length > 0 && ev.aids_removed.length > 0 && ' '}
                    {ev.aids_removed.length > 0 && `−${aids(ev.aids_removed)}`} ({AID_HINT})
                  </div>
                )}
              </td>
              <td>
                <EpistemicBadge status={ev.epistemic} confidence={ev.confidence} /> {pct(ev.confidence)}
              </td>
              <td>
                {ev.evidence.length > 0 ? (
                  <details>
                    <summary className="small">
                      {ev.evidence.length} item{ev.evidence.length === 1 ? '' : 's'}
                    </summary>
                    <ul className="bullets small">
                      {ev.evidence.map((e, j) => (
                        <li key={j}>{e}</li>
                      ))}
                    </ul>
                  </details>
                ) : (
                  <span className="muted">—</span>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function ms(v: number): string {
  return `${v.toLocaleString(undefined, { maximumFractionDigits: 1 })} ms`;
}

export function LoadEventsList({ events }: { events: LoadEvent[] }) {
  if (events.length === 0) return <p className="muted">No saturation episodes in this period.</p>;
  const sorted = [...events].sort((a, b) => t(b.start) - t(a.start));
  return (
    <ul className="presence-load-events">
      {sorted.map((ev, i) => (
        <li key={`${ev.start}-${i}`} className="card" data-testid="load-event">
          <p>
            <EpistemicBadge status="inferred" confidence={ev.confidence} />{' '}
            <strong data-testid="load-attribution">{ATTRIBUTION_LABEL[ev.attribution] ?? ev.attribution}</strong>{' '}
            <span className="small muted">({pct(ev.confidence)} confidence)</span>
          </p>
          <p className="small">
            {formatDateTime(ev.start)} – {ev.end ? formatDateTime(ev.end) : <span className="tag tag-warn">ongoing</span>}
            {' · '}peak {ms(ev.peak_queue_ms)}, median {ms(ev.median_queue_ms)} (baseline {ms(ev.baseline_ms)})
          </p>
          {ev.evidence.length > 0 && (
            <details>
              <summary className="small">Evidence</summary>
              <ul className="bullets small">
                {ev.evidence.map((e, j) => (
                  <li key={j}>{e}</li>
                ))}
              </ul>
            </details>
          )}
        </li>
      ))}
    </ul>
  );
}
