import { Link } from 'react-router-dom';
import { useNotices } from '../api/useEvents';

/** Small stack of toasts raised by server events (e.g. `network.changed`). */
export function Notices() {
  const { notices, dismiss } = useNotices();
  return (
    <div className="notices" role="status" aria-live="polite">
      {notices.map((n) => (
        <div key={n.id} className="notice">
          <span>
            {n.text}
            {n.href && (
              <>
                {' '}
                <Link to={n.href} onClick={() => dismiss(n.id)}>
                  View
                </Link>
              </>
            )}
          </span>
          <button
            type="button"
            className="notice-close"
            aria-label="Dismiss notice"
            onClick={() => dismiss(n.id)}
          >
            ×
          </button>
        </div>
      ))}
    </div>
  );
}
