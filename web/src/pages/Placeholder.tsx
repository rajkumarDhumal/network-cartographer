import type { NavRoute } from '../routes';

export function Placeholder({ route }: { route: NavRoute }) {
  return (
    <section className="page">
      <h1>{route.label}</h1>
      <div className="card placeholder">
        <p className="placeholder-phase">Coming in Phase {route.phase}</p>
        <p className="muted">{route.summary}</p>
      </div>
    </section>
  );
}
