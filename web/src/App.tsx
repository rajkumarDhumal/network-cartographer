import { lazy, Suspense, useState } from 'react';
import { QueryClientProvider } from '@tanstack/react-query';
import { BrowserRouter, Route, Routes } from 'react-router-dom';
import { createQueryClient } from './api/client';
import { EventsProvider } from './api/useEvents';
import { Layout } from './layout/Layout';
import { Dashboard } from './pages/Dashboard';
import { DevicePage } from './pages/DevicePage';
import { DevicesPage } from './pages/DevicesPage';
import { InfrastructurePage } from './pages/InfrastructurePage';
import { SecurityPage } from './pages/SecurityPage';
import { SettingsPage } from './pages/SettingsPage';
import { LabPage } from './pages/LabPage';
import { TrafficPage } from './pages/TrafficPage';
import { WifiPage } from './pages/WifiPage';
import { LanPage } from './pages/LanPage';
import { PresencePage } from './pages/PresencePage';
import { IntelligencePage } from './pages/IntelligencePage';
import { EnterprisePage } from './pages/EnterprisePage';
import { SurveyPage } from './pages/SurveyPage';
import { HistoryPage } from './pages/HistoryPage';
import { NotFound } from './pages/NotFound';
import { Placeholder } from './pages/Placeholder';
import { SessionPage } from './pages/SessionPage';
import { SessionsPage } from './pages/SessionsPage';
import { ROUTES } from './routes';

// Cytoscape + layouts are large; load them only when the map is opened.
const MapPage = lazy(() => import('./pages/MapPage').then((m) => ({ default: m.MapPage })));

export function App() {
  const [queryClient] = useState(createQueryClient);
  return (
    <QueryClientProvider client={queryClient}>
      <EventsProvider>
        <BrowserRouter>
          <Routes>
            <Route element={<Layout />}>
              <Route index element={<Dashboard />} />
              <Route path="/sessions" element={<SessionsPage />} />
              <Route path="/sessions/:id" element={<SessionPage />} />
              <Route
                path="/map"
                element={
                  <Suspense fallback={<p className="muted">Loading the network map…</p>}>
                    <MapPage />
                  </Suspense>
                }
              />
              <Route path="/devices" element={<DevicesPage />} />
              <Route path="/devices/:id" element={<DevicePage />} />
              <Route path="/settings" element={<SettingsPage />} />
              <Route path="/infrastructure" element={<InfrastructurePage />} />
              <Route path="/wifi" element={<WifiPage />} />
              <Route path="/security" element={<SecurityPage />} />
              <Route path="/traffic" element={<TrafficPage />} />
              <Route path="/lan" element={<LanPage />} />
              <Route path="/presence" element={<PresencePage />} />
              <Route path="/intelligence" element={<IntelligencePage />} />
              <Route path="/enterprise" element={<EnterprisePage />} />
              <Route path="/survey" element={<SurveyPage />} />
              <Route path="/history" element={<HistoryPage />} />
              <Route path="/lab" element={<LabPage />} />
              <Route path="/lab/:id" element={<LabPage />} />
              {ROUTES.filter((r) => r.phase !== undefined).map((r) => (
                <Route key={r.path} path={r.path} element={<Placeholder route={r} />} />
              ))}
              <Route path="*" element={<NotFound />} />
            </Route>
          </Routes>
        </BrowserRouter>
      </EventsProvider>
    </QueryClientProvider>
  );
}
