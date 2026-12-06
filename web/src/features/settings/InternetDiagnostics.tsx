import {
  useAsnDownloading,
  useDownloadAsnDatabase,
  useDownloadOuiDatabase,
  useOuiDownloading,
  useSettings,
  useUpdateSettings,
} from '../../api/settings';
import type { AsnDatabaseStatus, Settings } from '../../api/types';
import { ActionError, ErrorNote, Loading } from '../../components/QueryState';
import { formatDateTime } from '../sessions/format';

export const EXTERNAL_LOOKUPS_DISCLOSURE =
  'Allows traceroute to public servers, STUN public-IP lookup (Google/Cloudflare STUN), DNS resolver identification (Google/Akamai test names) and downloading the iptoasn.com ASN database (PDDL). These reveal your public IP to those services. Nothing else leaves your computer.';

export const ASN_ATTRIBUTION = 'IP-to-ASN data: iptoasn.com (PDDL)';

export const OUI_ATTRIBUTION =
  'MAC vendor data: IEEE Registration Authority public listing (or Wireshark manuf fallback)';

/** Settings → Internet diagnostics: the external-lookups opt-in and the ASN database (plan §14). */
export function InternetDiagnostics() {
  const settings = useSettings();
  return (
    <section className="section-gap-bottom" aria-labelledby="settings-inet-h">
      <h2 id="settings-inet-h">Internet diagnostics</h2>
      {settings.isPending ? (
        <Loading what="settings" />
      ) : settings.isError ? (
        <ErrorNote error={settings.error} what="settings" />
      ) : (
        <>
          <ExternalLookupsCard settings={settings.data} />
          <div className="grid section-gap">
            <AsnDatabaseCard settings={settings.data} />
            <OuiDatabaseCard settings={settings.data} />
          </div>
        </>
      )}
    </section>
  );
}

function ExternalLookupsCard({ settings }: { settings: Settings }) {
  const update = useUpdateSettings();
  const pendingValue = update.isPending ? update.variables?.external_lookups : undefined;
  const checked = pendingValue ?? settings.external_lookups;
  return (
    <div className="card">
      <label className="toggle">
        <input
          type="checkbox"
          role="switch"
          checked={checked}
          disabled={update.isPending}
          aria-describedby="external-lookups-desc"
          onChange={(e) => update.mutate({ external_lookups: e.target.checked })}
        />{' '}
        <strong>Allow external lookups</strong>{' '}
        <span className={`tag ${settings.external_lookups ? 'tag-ok' : 'tag-info'}`}>
          {settings.external_lookups ? 'on' : 'off'}
        </span>
      </label>
      <p id="external-lookups-desc" className="small muted">
        {EXTERNAL_LOOKUPS_DISCLOSURE}
      </p>
      {update.isError && <ActionError error={update.error} action="Could not save" />}
    </div>
  );
}

function AsnDatabaseCard({ settings }: { settings: Settings }) {
  const download = useDownloadAsnDatabase();
  const downloading = useAsnDownloading();
  const db = settings.asn_database;
  const busy = downloading || download.isPending;
  return (
    <div className="card" aria-labelledby="settings-asn-h">
      <h3 id="settings-asn-h">ASN database</h3>
      <dl className="kv">
        <dt>Status</dt>
        <dd>
          {db.installed ? (
            <span className="tag tag-ok">installed</span>
          ) : (
            <span className="tag tag-info">not installed</span>
          )}
        </dd>
        <dt>Entries</dt>
        <dd>{db.entries !== null ? db.entries.toLocaleString() : '—'}</dd>
        <dt>Updated</dt>
        <dd>{db.updated_at ? formatDateTime(db.updated_at) : '—'}</dd>
        <dt>Source</dt>
        <dd className="mono">{db.source ?? '—'}</dd>
      </dl>
      <p className="small muted">
        Used offline to name the network operator (ISP) of public addresses. Lookups never leave
        your computer once the file is downloaded.
      </p>
      <div className="actions">
        <button
          type="button"
          className="btn"
          disabled={!settings.external_lookups || busy}
          title={settings.external_lookups ? undefined : 'Turn on external lookups to download the database.'}
          onClick={() => download.mutate()}
        >
          {busy ? 'Downloading…' : db.installed ? 'Update' : 'Download'}
        </button>
        {!settings.external_lookups && (
          <span className="small muted">Turn on external lookups above to download.</span>
        )}
      </div>
      {download.isError && <ActionError error={download.error} action="Could not start the download" />}
      <p className="small muted">{ASN_ATTRIBUTION}</p>
    </div>
  );
}

const NOT_INSTALLED: AsnDatabaseStatus = { installed: false, source: null, updated_at: null, entries: null };

/** OUI (MAC vendor) database: names device vendors from globally administered MAC addresses. */
export function OuiDatabaseCard({ settings }: { settings: Settings }) {
  const download = useDownloadOuiDatabase();
  const downloading = useOuiDownloading();
  // Older backends may not send the field yet: treat it as not installed.
  const db = settings.oui_database ?? NOT_INSTALLED;
  const busy = downloading || download.isPending;
  const verb = db.installed ? 'Update' : 'Download';
  return (
    <div className="card" aria-labelledby="settings-oui-h" data-testid="oui-card">
      <h3 id="settings-oui-h">OUI (MAC vendor) database</h3>
      <dl className="kv">
        <dt>Status</dt>
        <dd>
          {db.installed ? (
            <span className="tag tag-ok">installed</span>
          ) : (
            <span className="tag tag-info">not installed</span>
          )}
        </dd>
        <dt>Entries</dt>
        <dd>{db.entries !== null ? db.entries.toLocaleString() : '—'}</dd>
        <dt>Updated</dt>
        <dd>{db.updated_at ? formatDateTime(db.updated_at) : '—'}</dd>
        <dt>Source</dt>
        <dd className="mono">{db.source ?? '—'}</dd>
      </dl>
      <p className="small muted">
        Used offline to name the maker of a device from its MAC address. Randomized (private) MAC
        addresses have no vendor.
      </p>
      <div className="actions">
        <button
          type="button"
          className="btn"
          aria-label={busy ? 'Downloading OUI database…' : `${verb} OUI database`}
          disabled={!settings.external_lookups || busy}
          title={settings.external_lookups ? undefined : 'Turn on external lookups to download the database.'}
          onClick={() => download.mutate()}
        >
          {busy ? 'Downloading…' : verb}
        </button>
        {!settings.external_lookups && (
          <span className="small muted">Turn on external lookups above to download.</span>
        )}
      </div>
      {download.isError && <ActionError error={download.error} action="Could not start the download" />}
      <p className="small muted">{OUI_ATTRIBUTION}</p>
    </div>
  );
}
