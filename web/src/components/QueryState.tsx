import { Link } from 'react-router-dom';
import { ApiProblem } from '../api/problem';

/** Plain-language message for an error, including the problem code if any. */
export function errorMessage(error: unknown): string {
  return error instanceof ApiProblem
    ? `${error.title}${error.detail ? ` — ${error.detail}` : ''}${error.code ? ` (${error.code})` : ''}`
    : error instanceof Error
      ? error.message
      : String(error);
}

/** Renders an API error in plain language, including the problem code if any. */
export function ErrorNote({ error, what }: { error: unknown; what: string }) {
  return (
    <div className="error-note" role="alert">
      Could not load {what}: {errorMessage(error)}
    </div>
  );
}

/** Plain-language next step for problem codes the user can act on. */
function problemHint(error: unknown) {
  if (!(error instanceof ApiProblem)) return null;
  switch (error.code) {
    case 'tier-not-authorized':
      return (
        <>
          {' '}
          This network has no active authorization for that tier.{' '}
          <Link to="/settings">Authorize it in Settings</Link>.
        </>
      );
    case 'discovery-running':
      return (
        <>
          {' '}
          Wait for the running job to finish, or use <strong>Stop all active scanning</strong>.
        </>
      );
    case 'external-lookups-disabled':
      return (
        <>
          {' '}
          Internet diagnostics are turned off.{' '}
          <Link to="/settings">Enable them in Settings</Link> to allow lookups that contact public
          servers.
        </>
      );
    case 'analysis-running':
      return <> An upstream analysis is already running; wait for it to finish.</>;
    case 'check-running':
      return <> A security check is already running for this network; wait for it to finish.</>;
    case 'download-running':
      return <> A download is already in progress; wait for it to finish.</>;
    case 'wifi-unavailable':
      return (
        <> No usable Wi-Fi adapter was found on this computer, so the radio environment cannot be scanned.</>
      );
    case 'capture-consent-required':
      return (
        <>
          {' '}
          Passive capture is turned off.{' '}
          <Link to="/settings">Turn it on in Settings</Link> to let this computer listen on its own
          network adapter.
        </>
      );
    case 'npcap-unavailable':
      return (
        <>
          {' '}
          Npcap, the free Windows packet-capture driver, is not installed or could not be loaded.
          Install it from npcap.com, then try again. See <Link to="/settings">Settings</Link> for the
          capture status.
        </>
      );
    case 'capture-running':
      return <> Capture is already running; stop it first if you want to restart it.</>;
    case 'monitor-running':
      return <> The presence monitor is already running.</>;
    case 'inference-running':
      return <> An inference run is already in progress; wait for it to finish.</>;
    case 'lab-busy':
      return <> Another experiment is running (one at a time); wait for it to finish.</>;
    case 'bad-manifest':
      return <> Fix the manifest and try again.</>;
    case 'data-in-use':
      return (
        <>
          {' '}
          Stop the work listed above first (end the session on the <Link to="/sessions">Sessions</Link> page, stop
          capture on <Link to="/traffic">Traffic</Link>, stop the monitor on <Link to="/presence">Presence</Link>),
          then try again.
        </>
      );
    case 'db-unavailable':
      return <> The database is not reachable right now; check that it is running and try again.</>;
    default:
      return null;
  }
}

/** True when `error` is an API problem with this code. */
export function hasProblemCode(error: unknown, code: string): boolean {
  return error instanceof ApiProblem && error.code === code;
}

/** Renders a failed action (mutation) error: "<action>: <title> — <detail>". */
export function ActionError({ error, action }: { error: unknown; action: string }) {
  return (
    <div className="error-note" role="alert">
      {action}: {errorMessage(error)}
      {problemHint(error)}
    </div>
  );
}

export function Loading({ what }: { what: string }) {
  return <p className="muted">Loading {what}…</p>;
}
