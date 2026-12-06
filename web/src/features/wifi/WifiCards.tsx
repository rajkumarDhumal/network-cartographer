import { HwAddr } from '../../components/HwAddr';
import { redactHw } from '../intelligence/intelligence';
import type { BssEntry, ChannelRecommendation, PhysicalAp, WifiReport } from '../../api/types';
import { EpistemicBadge } from '../../components/EpistemicBadge';
import { confidenceTier } from '../infrastructure/infra';
import {
  bandLabel,
  connectedEntry,
  scoreWidth,
  securityLabel,
  signalText,
  sortEntries,
  ssidText,
  weakSecurityKind,
  weakSecurityReason,
} from './wifi';

export function ConnectedSummary({ report }: { report: WifiReport }) {
  const e = connectedEntry(report);
  if (!e) {
    return (
      <p className="muted" data-testid="wifi-connected">
        Not connected to a Wi-Fi network in this scan (or the connected network was not in the scan results).
      </p>
    );
  }
  return (
    <p className="wifi-connected" data-testid="wifi-connected">
      <EpistemicBadge status="observed" /> Connected to <strong>{ssidText(e.ssid)}</strong>{' '}
      <HwAddr value={e.bssid} /> · channel {e.channel} · {bandLabel(e.band)} · {e.rssi_dbm} dBm (
      {signalText(e.rssi_dbm)})
    </p>
  );
}

export function WeakSecurityChip({ entry }: { entry: Pick<BssEntry, 'security' | 'ciphers'> }) {
  const kind = weakSecurityKind(entry);
  if (!kind) return null;
  return (
    <span className="tag tag-warn" title={weakSecurityReason(entry) ?? undefined} data-testid="weak-security">
      weak: {kind}
    </span>
  );
}

export function ApCard({ ap }: { ap: PhysicalAp }) {
  return (
    <article className={`card ap-card${ap.connected ? ' ap-connected' : ''}`} data-testid="ap-card">
      <h3>
        {ap.ssids.length ? ap.ssids.map((s) => ssidText(s)).join(', ') : ssidText(null)}{' '}
        {ap.connected && <span className="tag tag-ok">connected</span>}
      </h3>
      <p className="small">
        <EpistemicBadge status="inferred" confidence={ap.confidence} /> One physical access point, confidence{' '}
        {confidenceTier(ap.confidence)} ({Math.round(ap.confidence * 100)}%)
      </p>
      <dl className="kv">
        <dt>BSSIDs</dt>
        <dd className="mono small">{redactHw(ap.bssids.join(', '))}</dd>
        <dt>Bands</dt>
        <dd>{ap.bands.map(bandLabel).join(', ') || '—'}</dd>
        <dt>Signal</dt>
        <dd>
          {ap.rssi_dbm} dBm ({signalText(ap.rssi_dbm)})
        </dd>
        <dt>Stations</dt>
        <dd>{ap.stations ?? <span className="muted">not reported</span>}</dd>
      </dl>
      {ap.evidence.length > 0 && (
        <ul className="bullets small">
          {ap.evidence.map((e, i) => (
            <li key={i}>{e}</li>
          ))}
        </ul>
      )}
    </article>
  );
}

export function RecommendationCard({ rec }: { rec: ChannelRecommendation }) {
  const maxScore = Math.max(0, ...rec.per_channel.map((c) => c.score));
  const label = bandLabel(rec.band);
  return (
    <section className="card" aria-label={`Channels ${label}`} data-testid={`rec-${rec.band}`}>
      <h3>
        {label} <EpistemicBadge status="inferred" />
      </h3>
      <p data-testid="rec-summary">
        Current channel: <strong>{rec.current_channel ?? '—'}</strong>
        {' · '}
        {rec.recommended_channel === null ? (
          <span>
            Recommended: <strong>keep the current channel</strong> (already close to the best)
          </span>
        ) : (
          <span>
            Recommended: <strong data-testid="rec-channel">{rec.recommended_channel}</strong>
          </span>
        )}
      </p>
      {rec.per_channel.length > 0 && (
        <ul className="chan-bars" aria-label={`Channel load ${label}`}>
          {rec.per_channel.map((c) => {
            const current = c.channel === rec.current_channel;
            const best = c.channel === rec.recommended_channel;
            return (
              <li key={c.channel} className={`chan-row${current ? ' chan-current' : ''}${best ? ' chan-best' : ''}`}>
                <span className="chan-label">ch {c.channel}</span>
                <span className="chan-track" aria-hidden="true">
                  <span className="chan-bar" style={{ width: `${scoreWidth(c.score, maxScore)}%` }} />
                </span>
                <span className="chan-meta small">
                  {c.networks} network{c.networks === 1 ? '' : 's'}
                  {c.strongest_dbm !== null && <> · strongest {c.strongest_dbm} dBm</>}
                  {c.utilization_pct !== null && <> · {Math.round(c.utilization_pct)}% busy</>}
                  {current && <> · current</>}
                  {best && <> · recommended</>}
                </span>
              </li>
            );
          })}
        </ul>
      )}
      <p className="small muted">Shorter bar = less contention (lower score).</p>
      {rec.reasons.length > 0 && (
        <ul className="bullets small">
          {rec.reasons.map((r, i) => (
            <li key={i}>{r}</li>
          ))}
        </ul>
      )}
    </section>
  );
}

export function BssTable({ entries }: { entries: BssEntry[] }) {
  if (entries.length === 0) return <p className="muted">No networks in this scan.</p>;
  return (
    <div className="table-wrap">
      <table className="table">
        <caption className="small muted">
          <EpistemicBadge status="observed" /> {entries.length} BSS{entries.length === 1 ? '' : 'es'} heard by this
          computer's adapter
        </caption>
        <thead>
          <tr>
            <th scope="col">SSID</th>
            <th scope="col">BSSID</th>
            <th scope="col">Band / channel / width</th>
            <th scope="col">RSSI</th>
            <th scope="col">Security</th>
            <th scope="col">PMF</th>
            <th scope="col">WPS</th>
            <th scope="col">Stations / busy</th>
          </tr>
        </thead>
        <tbody>
          {sortEntries(entries).map((e) => (
            <tr key={e.bssid} data-testid="bss-row" className={e.connected ? 'bss-connected' : undefined}>
              <td>
                {e.ssid ? e.ssid : <span className="muted">{ssidText(null)}</span>}
                {e.connected && (
                  <>
                    {' '}
                    <span className="tag tag-ok">connected</span>
                  </>
                )}
              </td>
              <td><HwAddr value={e.bssid} className="mono small" /></td>
              <td>
                {bandLabel(e.band)} / {e.channel}
                {e.channel_width_mhz !== null && <> / {e.channel_width_mhz} MHz</>}
              </td>
              <td>{e.rssi_dbm} dBm</td>
              <td>
                {securityLabel(e.security)}
                {e.ciphers.length > 0 && <span className="small muted"> ({e.ciphers.join('/')})</span>}{' '}
                <WeakSecurityChip entry={e} />
              </td>
              <td>{e.pmf ?? <span className="muted">—</span>}</td>
              <td>{e.wps ? <span className="tag tag-info">on</span> : 'off'}</td>
              <td>
                {e.bss_load ? (
                  <>
                    {e.bss_load.stations} / {Math.round(e.bss_load.utilization_pct)}%
                  </>
                ) : (
                  <span className="muted">not reported</span>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
