import { NavLink } from 'react-router-dom';
import { ROUTES } from '../routes';

export function Nav() {
  return (
    <nav aria-label="Main">
      <ul className="nav">
        {ROUTES.map((r) => (
          <li key={r.path}>
            <NavLink
              to={r.path}
              end={r.path === '/'}
              className={({ isActive }) => (isActive ? 'nav-link active' : 'nav-link')}
            >
              <span>{r.label}</span>
              {r.phase !== undefined && <span className="nav-phase">P{r.phase}</span>}
            </NavLink>
          </li>
        ))}
      </ul>
    </nav>
  );
}
