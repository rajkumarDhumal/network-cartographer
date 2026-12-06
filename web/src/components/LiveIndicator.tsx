import { useEvents } from '../api/useEvents';

const LABEL = {
  connecting: 'Connecting…',
  open: 'Live',
  error: 'Disconnected',
} as const;

/** Shows the state of this tab's SSE stream and the last heartbeat. */
export function LiveIndicator() {
  const { connection, lastHeartbeat } = useEvents();
  const hb = lastHeartbeat ? new Date(lastHeartbeat).toLocaleTimeString() : 'none yet';
  return (
    <div
      className={`live live-${connection}`}
      role="status"
      aria-live="polite"
      title={`Event stream: ${LABEL[connection]}. Last heartbeat: ${hb}`}
    >
      <span className="live-dot" aria-hidden="true" />
      <span>{LABEL[connection]}</span>
      <span className="muted small">heartbeat {hb}</span>
    </div>
  );
}
