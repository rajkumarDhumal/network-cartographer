import { useState } from 'react';
import { Link } from 'react-router-dom';
import { useQueryClient } from '@tanstack/react-query';
import { lanKeys, useLan } from '../api/lan';
import { ApiProblem } from '../api/problem';
import { useSettings, useUpdateSettings } from '../api/settings';
import { EpistemicBadge } from '../components/EpistemicBadge';
import { ActionError, ErrorNote, Loading } from '../components/QueryState';
import {
  CataloguePanel, DeviceCard, EcosystemsPanel, FilterBar, HealthPanel, NotesPanel, WhoUsesWhat,
} from '../features/lan/LanParts';
import { filterDevices, HOUR_OPTIONS, NO_FILTERS, sensitiveTypes, type LanFilters } from '../features/lan/lan';

/** /lan — Local services: a passive picture built only from broadcast/multicast announcements. */
export function LanPage() {
  const [hours, setHours] = useState(24);
  const [filters, setFilters] = useState<LanFilters>(NO_FILTERS);
  const lan = useLan(hours);
  const settings = useSettings();
  const update = useUpdateSettings();
  const qc = useQueryClient();

  const insight = lan.data;
  const notFound = lan.error instanceof ApiProblem && lan.error.status === 404;
  const stored = settings.data?.personal_activity ?? insight?.personal_activity ?? false;
  const checked = update.isPending ? (update.variables?.personal_activity ?? stored) : stored;
  const sensitive = insight ? sensitiveTypes(insight.catalogue) : new Set<string>();
  const shown = insight ? filterDevices(insight.devices, filters, sensitive) : [];

  return (
    <section className="page">
      <header className="page-header">
        <h1>Local services</h1>
        <label className="small">
          Time range{' '}
          <select value={hours} onChange={(e) => setHours(Number(e.target.value))}>
            {HOUR_OPTIONS.map((o) => (
              <option key={o.hours} value={o.hours}>{o.label}</option>
            ))}
          </select>
        </label>
      </header>
      <p className="small muted">
        Built only from announcements devices broadcast to the whole network. Other devices&apos; browsing and app traffic are
        not visible from a Wi-Fi laptop, and this page never tries to see it.
      </p>

      <section className="card section-gap">
        <label className="toggle">
          <input
            type="checkbox"
            checked={checked}
            disabled={update.isPending}
            onChange={(e) =>
              update.mutate(
                { personal_activity: e.target.checked },
                { onSuccess: () => void qc.invalidateQueries({ queryKey: lanKeys.all }) },
              )
            }
          />
          Show activity patterns for phones and computers
        </label>
        <p className="small muted">
          This reveals when people are active at home. It is off by default and shown only to you, the owner.
        </p>
        {update.isError && <ActionError error={update.error} action="Could not change the setting" />}
      </section>

      {lan.isPending ? (
        <Loading what="local services" />
      ) : notFound ? (
        <p className="muted section-gap" data-testid="lan-empty">
          No broadcast announcements captured yet. Start passive capture on the <Link to="/traffic">Traffic page</Link>, then
          come back after a few minutes.
        </p>
      ) : lan.isError ? (
        <ErrorNote error={lan.error} what="local services" />
      ) : insight ? (
        <>
          <section className="section-gap" data-testid="lan-devices">
            <h2>Devices <EpistemicBadge status="observed" showLabel /></h2>
            <p className="small muted">
              Names and announced services are observed; roles, ecosystems and activity patterns are inferred.
            </p>
            <FilterBar insight={insight} filters={filters} onChange={setFilters} />
            <p className="small" data-testid="lan-count">
              Showing {shown.length} of {insight.devices.length} devices
            </p>
            {shown.length === 0 ? (
              <p className="muted">No devices match the filters.</p>
            ) : (
              <div className="grid-cards">
                {shown.map((d) => <DeviceCard key={d.mac} d={d} sensitive={sensitive} />)}
              </div>
            )}
          </section>
          <WhoUsesWhat insight={insight} />
          <EcosystemsPanel insight={insight} />
          <CataloguePanel insight={insight} />
          <HealthPanel insight={insight} />
          <NotesPanel notes={insight.notes} />
        </>
      ) : null}
    </section>
  );
}
