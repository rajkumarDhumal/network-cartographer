import { Link } from 'react-router-dom';
import { formatBytes, formatCount, useCaptureStatus, useStartCapture, useStopCapture } from '../../api/traffic';
import type { CaptureStatus } from '../../api/types';
import { ActionError, ErrorNote, Loading } from '../../components/QueryState';
import { formatDateTime } from '../sessions/format';

export const NPCAP_MISSING_TEXT =
  'Npcap, the free Windows packet-capture driver, is not installed (or could not be loaded). Capture needs it; everything else in the app works without it. Install it from npcap.com and reload this page.';

export const CONSENT_MISSING_TEXT = 'Passive capture is turned off. Nothing is being recorded.';

/** Why Start is unavailable, or null when it can be pressed. */
export function startBlockedReason(s: CaptureStatus): string | null {
  if (!s.consent) return 'Turn on passive capture in Settings first.';
  if (!s.npcap_installed) return 'Install Npcap first.';
  return null;
}

/** Traffic page → capture status and Start/Stop, with problems explained inline. */
export function CaptureBar() {
  const status = useCaptureStatus();
  const start = useStartCapture();
  const stop = useStopCapture();

  if (status.isPending) {
    return (
      <section className="card" aria-label="Capture">
        <Loading what="capture status" />
      </section>
    );
  }
  if (status.isError) {
    return (
      <section className="card" aria-label="Capture">
        <ErrorNote error={status.error} what="capture status" />
      </section>
    );
  }

  const s = status.data;
  const blocked = startBlockedReason(s);
  const busy = start.isPending || stop.isPending;
  return (
    <section className="card capture-bar" aria-label="Capture" data-testid="capture-bar">
      <div className="capture-row">
        <span data-testid="capture-state">
          {s.running ? <span className="tag tag-ok">capturing</span> : <span className="tag tag-info">stopped</span>}
        </span>
        {s.running ? (
          <dl className="capture-stats small">
            <dt>Interface</dt>
            <dd className="mono">{s.interface ?? '—'}</dd>
            <dt>Packets</dt>
            <dd data-testid="capture-packets">{formatCount(s.packets)}</dd>
            <dt>Bytes</dt>
            <dd>{formatBytes(s.bytes)}</dd>
            <dt>Dropped</dt>
            <dd className={s.dropped > 0 ? 'text-warn' : undefined}>{formatCount(s.dropped)}</dd>
            <dt>Since</dt>
            <dd>{s.started_at ? formatDateTime(s.started_at) : '—'}</dd>
          </dl>
        ) : (
          <span className="small muted">Not listening.</span>
        )}
        <span className="capture-buttons">
          {s.running ? (
            <button type="button" className="btn" disabled={busy} onClick={() => stop.mutate()}>
              {stop.isPending ? 'Stopping…' : 'Stop capture'}
            </button>
          ) : (
            <button
              type="button"
              className="btn btn-primary"
              disabled={busy || blocked !== null}
              title={blocked ?? undefined}
              onClick={() => start.mutate()}
            >
              {start.isPending ? 'Starting…' : 'Start capture'}
            </button>
          )}
        </span>
      </div>

      {!s.consent && (
        <p className="banner banner-info small" data-testid="capture-consent-off">
          {CONSENT_MISSING_TEXT} <Link to="/settings">Turn it on in Settings</Link> after reading what it records.
        </p>
      )}
      {!s.npcap_installed && (
        <p className="banner banner-warning small" data-testid="capture-npcap-missing">
          {NPCAP_MISSING_TEXT}
        </p>
      )}
      {s.error && (
        <p className="banner banner-warning small" role="status">
          Capture problem: {s.error}
        </p>
      )}
      {start.isError && <ActionError error={start.error} action="Could not start capture" />}
      {stop.isError && <ActionError error={stop.error} action="Could not stop capture" />}
    </section>
  );
}
