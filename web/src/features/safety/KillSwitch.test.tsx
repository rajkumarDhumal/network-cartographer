import { act, fireEvent, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  applyJobProgress,
  applyJobRun,
  jobKeys,
  runningJobs,
  shouldShowKillSwitch,
  type TrackedJobs,
} from '../../api/discovery';
import type { DiscoveryRun } from '../../api/types';
import { createTestClient, jsonResponse, mockFetch, renderWithProviders } from '../../test/render';
import { KillSwitch } from './KillSwitch';

const run = (over: Partial<DiscoveryRun> = {}): DiscoveryRun => ({
  job_id: 'j-1',
  session_id: 's-1',
  tier: 'discover',
  methods: ['arp', 'mdns'],
  scope: ['192.168.1.0/24'],
  started_at: '2026-12-05T10:00:00Z',
  finished_at: null,
  probes_sent: 10,
  hosts_found: 2,
  status: 'running',
  error: null,
  ...over,
});

beforeEach(() => localStorage.clear());
afterEach(() => vi.unstubAllGlobals());

describe('kill switch visibility logic', () => {
  it('is visible only while a job is running', () => {
    expect(shouldShowKillSwitch({})).toBe(false);
    let jobs: TrackedJobs = applyJobRun({}, run());
    expect(shouldShowKillSwitch(jobs)).toBe(true);
    jobs = applyJobRun(jobs, run({ status: 'completed', finished_at: '2026-12-05T10:01:00Z' }));
    expect(shouldShowKillSwitch(jobs)).toBe(false);
  });

  it('shows for a job known only from SSE job.progress', () => {
    const jobs = applyJobProgress({}, { job_id: 'j-9', probes_sent: 5, hosts_found: 1, phase: 'arp' });
    expect(runningJobs(jobs).map((j) => j.job_id)).toEqual(['j-9']);
  });

  it('never lets a late progress event or stale poll resurrect a finished job', () => {
    let jobs = applyJobRun({}, run({ status: 'cancelled' }));
    jobs = applyJobProgress(jobs, { job_id: 'j-1', probes_sent: 99, hosts_found: 3, phase: 'arp' });
    jobs = applyJobRun(jobs, run({ status: 'running' }));
    expect(shouldShowKillSwitch(jobs)).toBe(false);
  });
});

describe('KillSwitch', () => {
  it('renders nothing when no job is running', () => {
    mockFetch(() => undefined);
    const { container } = renderWithProviders(<KillSwitch />);
    expect(container).toBeEmptyDOMElement();
  });

  it('appears for a running job and calls POST /discovery/stop', async () => {
    let stopped = false;
    const fetchMock = mockFetch((m, p) => {
      if (m === 'GET' && p === '/jobs/j-1')
        return jsonResponse(run(stopped ? { status: 'cancelled', finished_at: '2026-12-05T10:00:05Z' } : {}));
      if (m === 'POST' && p === '/discovery/stop') {
        stopped = true;
        return jsonResponse({ cancelled: 1 });
      }
      return undefined;
    });
    const client = createTestClient();
    client.setQueryData(jobKeys.tracked, applyJobRun({}, run()));
    renderWithProviders(<KillSwitch />, client);

    const button = await screen.findByRole('button', { name: 'Stop all active scanning' });
    expect(screen.getByRole('status')).toHaveTextContent('1 job running');
    fireEvent.click(button);

    expect(await screen.findByText(/Stop requested: 1 job cancelled/)).toBeInTheDocument();
    expect(fetchMock.mock.calls.some(([u, i]) => String(u).endsWith('/discovery/stop') && i?.method === 'POST')).toBe(true);
    await waitFor(() =>
      expect(screen.queryByRole('button', { name: 'Stop all active scanning' })).not.toBeInTheDocument(),
    );
  });

  it('picks up a job announced by SSE after mount', async () => {
    mockFetch((m, p) => (m === 'GET' && p === '/jobs/j-2' ? jsonResponse(run({ job_id: 'j-2' })) : undefined));
    const client = createTestClient();
    renderWithProviders(<KillSwitch />, client);
    expect(screen.queryByRole('button')).not.toBeInTheDocument();
    act(() => {
      client.setQueryData<TrackedJobs>(jobKeys.tracked, (j) =>
        applyJobProgress(j ?? {}, { job_id: 'j-2', probes_sent: 3, hosts_found: 0, phase: 'mdns' }),
      );
    });
    expect(await screen.findByRole('button', { name: 'Stop all active scanning' })).toBeInTheDocument();
  });

  it('restores a running job remembered across reloads', async () => {
    localStorage.setItem('nc.latestJobId', 'j-3');
    mockFetch((m, p) => (m === 'GET' && p === '/jobs/j-3' ? jsonResponse(run({ job_id: 'j-3' })) : undefined));
    renderWithProviders(<KillSwitch />);
    expect(await screen.findByRole('button', { name: 'Stop all active scanning' })).toBeInTheDocument();
  });
});
