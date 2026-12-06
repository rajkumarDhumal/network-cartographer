import { Link } from 'react-router-dom';
import { useSettings, useUpdateSettings } from '../../api/settings';
import { useCaptureStatus } from '../../api/traffic';
import type { Settings } from '../../api/types';
import { ActionError, ErrorNote, Loading } from '../../components/QueryState';

export const PASSIVE_CAPTURE_DISCLOSURE = [
  "Listens on this computer's own Wi-Fi (or wired) network adapter. It sends nothing.",
  "Records packet headers (addresses, ports, sizes, times) of this computer's own traffic, plus the broadcast and multicast other devices send to everyone (for example ARP, mDNS, DHCP), and the names in plaintext DNS lookups.",
  "Never records the content of any traffic, and never records other devices' private traffic.",
  'Needs Npcap, the free Windows packet-capture driver.',
];

/** Settings → Passive capture: the consent toggle (plan Phase 7) and the Npcap status. */
export function PassiveCapture() {
  const settings = useSettings();
  return (
    <section className="section-gap-bottom" aria-labelledby="settings-capture-h">
      <h2 id="settings-capture-h">Passive capture</h2>
      {settings.isPending ? (
        <Loading what="settings" />
      ) : settings.isError ? (
        <ErrorNote error={settings.error} what="settings" />
      ) : (
        <PassiveCaptureCard settings={settings.data} />
      )}
    </section>
  );
}

function PassiveCaptureCard({ settings }: { settings: Settings }) {
  const update = useUpdateSettings();
  const status = useCaptureStatus();
  const on = settings.passive_capture ?? false;
  const pendingValue = update.isPending ? update.variables?.passive_capture : undefined;
  const checked = pendingValue ?? on;
  return (
    <div className="card" data-testid="passive-capture-card">
      <label className="toggle">
        <input
          type="checkbox"
          role="switch"
          aria-label="Allow passive capture"
          checked={checked}
          disabled={update.isPending}
          aria-describedby="passive-capture-desc"
          onChange={(e) => update.mutate({ passive_capture: e.target.checked })}
        />{' '}
        <strong>Allow passive capture</strong>{' '}
        <span className={`tag ${on ? 'tag-ok' : 'tag-info'}`}>{on ? 'on' : 'off'}</span>
      </label>
      <ul id="passive-capture-desc" className="bullets small muted" data-testid="passive-capture-disclosure">
        {PASSIVE_CAPTURE_DISCLOSURE.map((t) => (
          <li key={t}>{t}</li>
        ))}
      </ul>
      {update.isError && <ActionError error={update.error} action="Could not save" />}
      <dl className="kv">
        <dt>Npcap</dt>
        <dd data-testid="npcap-status">
          {status.isPending ? (
            <span className="muted">checking…</span>
          ) : status.isError ? (
            <span className="muted">status unavailable</span>
          ) : status.data.npcap_installed ? (
            <>
              <span className="tag tag-ok">installed</span>
              {status.data.npcap_version && <span className="small muted"> {status.data.npcap_version}</span>}
            </>
          ) : (
            <>
              <span className="tag tag-warn">not installed</span>{' '}
              <span className="small">Install Npcap from npcap.com to use capture; nothing else depends on it.</span>
            </>
          )}
        </dd>
        <dt>Capture</dt>
        <dd>
          {status.isSuccess && status.data.running ? (
            <span className="tag tag-ok">running</span>
          ) : (
            <span className="muted">stopped</span>
          )}{' '}
          <Link to="/traffic" className="small">
            Open Traffic
          </Link>
        </dd>
      </dl>
    </div>
  );
}
