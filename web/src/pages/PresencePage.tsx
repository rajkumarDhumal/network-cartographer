import { useState } from 'react';
import { networkName, pickCurrentNetwork, useNetworks } from '../api/networks';
import { HOURS, usePresence } from '../api/presence';
import { ApiProblem } from '../api/problem';
import type { PresenceSummary } from '../api/types';
import { ErrorNote, Loading } from '../components/QueryState';
import {
  DeviceCountCard,
  LoadChart,
  LoadEventsList,
  MonitorBar,
  PresenceEventsTable,
  RadioCharts,
} from '../features/presence/PresenceCards';
import { formatDateTime } from '../features/sessions/format';

export const DEFAULT_HOURS = 24;

export const PRESENCE_PRIVACY_NOTE =
  'Household data for the network owner only: it stays on this computer, and device hardware addresses are shown only by their vendor prefix.';

/** /presence — who is home: device count, joins/leaves on your access point and household load (Phase 9). */
export function PresencePage() {
  const networks = useNetworks();
  const [networkSel, setNetworkSel] = useState<string | null>(null);
  const [hours, setHours] = useState(DEFAULT_HOURS);
  const items = networks.data?.items ?? [];
  const networkId = networkSel ?? pickCurrentNetwork(items)?.id;
  const summary = usePresence(networkId, hours);
  const notFound = summary.error instanceof ApiProblem && summary.error.status === 404;

  return (
    <section className="page">
      <header className="page-header">
        <h1>Presence</h1>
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
        How many devices are on your network, when they come and go on your access point, and when the
        household internet link is busy — all heard by this computer as an ordinary Wi-Fi client.{' '}
        <span data-testid="presence-privacy">{PRESENCE_PRIVACY_NOTE}</span>
      </p>

      <MonitorBar fallback={summary.data?.monitor} />

      <div className="actions infra-actions section-gap">
        <label className="small">
          Period{' '}
          <select aria-label="Period" value={hours} onChange={(e) => setHours(Number(e.target.value))}>
            {HOURS.map((h) => (
              <option key={h.hours} value={h.hours}>
                last {h.label}
              </option>
            ))}
          </select>
        </label>
      </div>

      {networks.isPending ? (
        <Loading what="networks" />
      ) : networks.isError ? (
        <ErrorNote error={networks.error} what="networks" />
      ) : networkId === undefined || notFound ? (
        <p className="muted">No network observed yet — start an observation session first.</p>
      ) : summary.data ? (
        <PresenceView summary={summary.data} />
      ) : summary.isError ? (
        <ErrorNote error={summary.error} what="presence" />
      ) : (
        <Loading what="presence" />
      )}
    </section>
  );
}

export function PresenceView({ summary }: { summary: PresenceSummary }) {
  return (
    <>
      <p className="small muted">
        {formatDateTime(summary.start)} – {formatDateTime(summary.end)}
      </p>
      {summary.notes.map((n, i) => (
        <p key={i} className="banner banner-info small" data-testid="presence-note">
          {n}
        </p>
      ))}

      <DeviceCountCard count={summary.count} />

      <section className="card section-gap" aria-labelledby="presence-radio-h">
        <h2 id="presence-radio-h">Your access point over time</h2>
        <p className="small muted">Station count and airtime as the access point announces them in its beacons (Observed).</p>
        <RadioCharts radio={summary.radio} start={summary.start} end={summary.end} />
      </section>

      <section className="card section-gap" aria-labelledby="presence-events-h">
        <h2 id="presence-events-h">Joins and leaves</h2>
        <p className="small muted">
          Inferred from changes in the station count; a device is named only when its arrival lines up with
          something this computer heard from it. Association IDs (AIDs) are slots the access point hands out — a
          hint, not an identity.
        </p>
        <PresenceEventsTable events={summary.events} />
      </section>

      <section className="card section-gap" aria-labelledby="presence-load-h">
        <h2 id="presence-load-h">Household internet load</h2>
        <p className="small muted">
          Extra delay at your provider's first hop rises when someone in the household saturates the link.
          Episodes are attributed to this computer when its own traffic explains them.
        </p>
        {summary.monitor.load_consent || summary.load.length > 0 ? (
          <LoadChart load={summary.load} start={summary.start} end={summary.end} />
        ) : (
          <p className="muted">The load sensor has not run (needs internet diagnostics).</p>
        )}
        <h3 className="section-gap">Busy periods</h3>
        <LoadEventsList events={summary.load_events} />
      </section>
    </>
  );
}
