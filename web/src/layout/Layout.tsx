import { Outlet } from 'react-router-dom';
import { Nav } from './Nav';
import { LiveIndicator } from '../components/LiveIndicator';
import { Notices } from '../components/Notices';
import { KillSwitch } from '../features/safety/KillSwitch';

export function Layout() {
  return (
    <div className="shell">
      <aside className="sidebar">
        <div className="brand">Network Cartographer</div>
        <Nav />
        <div className="sidebar-footer">
          <LiveIndicator />
        </div>
      </aside>
      <main className="content">
        <header className="layout-header">
          <KillSwitch />
        </header>
        <Outlet />
      </main>
      <Notices />
    </div>
  );
}
