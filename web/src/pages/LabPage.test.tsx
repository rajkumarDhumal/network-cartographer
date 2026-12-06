import { act, fireEvent, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { EventsProvider } from '../api/useEvents';
import type { ExperimentSummary } from '../api/types';
import { Notices } from '../components/Notices';
import { manifest, result, summary } from '../features/lab/fixtures';
import { LAB_DISCLAIMER } from '../features/lab/lab';
import { ResultView } from '../features/lab/ResultView';
import { jsonResponse, mockFetch, renderWithProviders, type Route } from '../test/render';
import { LabPage } from './LabPage';

class FakeEventSource {
  static instances: FakeEventSource[] = [];
  static readonly CONNECTING = 0;
  static readonly OPEN = 1;
  static readonly CLOSED = 2;
  readyState = 1;
  onopen: (() => void) | null = null;
  onerror: (() => void) | null = null;
  private listeners = new Map<string, ((ev: MessageEvent<string>) => void)[]>();
  constructor(public url: string) {
    FakeEventSource.instances.push(this);
  }
  addEventListener(type: string, fn: (ev: MessageEvent<string>) => void) {
    this.listeners.set(type, [...(this.listeners.get(type) ?? []), fn]);
  }
  close() {
    this.readyState = 2;
  }
  emit(type: string, data: unknown) {
    const ev = new MessageEvent<string>(type, { data: JSON.stringify(data) });
    for (const fn of this.listeners.get(type) ?? []) fn(ev);
  }
}

const problem = (status: number, code: string, title: string, detail?: string) =>
  jsonResponse({ type: 'about:blank', title, status, code, detail }, status);

const presetA = manifest();
const presetB = manifest({ name: 'Fingerprint baseline', kind: 'fingerprint', seed: 7, replicates: 5 });

interface Opts {
  experiments?: () => ExperimentSummary[];
  extra?: Route;
}

function routes({ experiments = () => [summary()], extra }: Opts = {}): Route {
  return (m, p) => {
    const r = extra?.(m, p);
    if (r) return r;
    if (m === 'GET' && p === '/lab/presets') return jsonResponse({ items: [presetA, presetB] });
    if (m === 'GET' && p === '/lab/experiments') return jsonResponse({ items: experiments() });
    return undefined;
  };
}

const accepted = (id: string) => jsonResponse({ run_id: id, status: 'running' }, 202);

function postBodies(fetchMock: ReturnType<typeof mockFetch>, path: string): unknown[] {
  return fetchMock.mock.calls
    .filter(([u, init]) => String(u).endsWith(path) && (init?.method ?? 'GET') === 'POST')
    .map(([, init]) => (init?.body === undefined ? undefined : JSON.parse(String(init.body))));
}

beforeEach(() => {
  FakeEventSource.instances = [];
});
afterEach(() => vi.unstubAllGlobals());

describe('LabPage — presets', () => {
  it('shows the disclaimer and simulated badge, renders one card per preset, and Run POSTs the manifest', async () => {
    const fetchMock = mockFetch(
      routes({ extra: (m, p) => (m === 'POST' && p === '/lab/experiments' ? accepted('exp-9') : undefined) }),
    );
    renderWithProviders(<LabPage />);

    expect(screen.getAllByTestId('lab-disclaimer')[0]).toHaveTextContent(LAB_DISCLAIMER);
    expect(screen.getAllByRole('img', { name: /Simulated/ }).length).toBeGreaterThan(0);

    const cards = await screen.findAllByTestId('preset-card');
    expect(cards).toHaveLength(2);
    expect(cards[1]).toHaveTextContent('Fingerprint baseline');
    expect(cards[1]).toHaveTextContent('Device fingerprinting');
    expect(cards[1]).toHaveTextContent('Seed7');
    expect(cards[1]).toHaveTextContent('Replicates5');

    fireEvent.click(screen.getByRole('button', { name: 'Run NAT calibration sweep' }));
    expect(await screen.findByTestId('lab-progress')).toHaveTextContent('Starting…');
    expect(postBodies(fetchMock, '/lab/experiments')).toEqual([presetA]);
    // one experiment at a time: Run is disabled while one is tracked
    expect(screen.getByRole('button', { name: 'Run Fingerprint baseline' })).toBeDisabled();
  });

  it('409 lab-busy is shown inline on the card', async () => {
    mockFetch(
      routes({
        extra: (m, p) =>
          m === 'POST' && p === '/lab/experiments' ? problem(409, 'lab-busy', 'Lab busy') : undefined,
      }),
    );
    renderWithProviders(<LabPage />);
    fireEvent.click(await screen.findByRole('button', { name: 'Run Fingerprint baseline' }));
    const card = screen.getAllByTestId('preset-card')[1]!;
    const alert = await within(card).findByRole('alert');
    expect(alert).toHaveTextContent('Could not start the experiment: Lab busy (lab-busy)');
    expect(alert).toHaveTextContent(/one at a time/);
  });

  it('400 bad-manifest shows the server detail', async () => {
    mockFetch(
      routes({
        extra: (m, p) =>
          m === 'POST' && p === '/lab/experiments'
            ? problem(400, 'bad-manifest', 'Bad manifest', 'replicates must be ≤ 1000')
            : undefined,
      }),
    );
    renderWithProviders(<LabPage />);
    fireEvent.click(await screen.findByRole('button', { name: 'Run NAT calibration sweep' }));
    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent('Bad manifest — replicates must be ≤ 1000 (bad-manifest)');
  });

  it('invalid JSON in the manifest editor blocks the POST; a valid edit is posted', async () => {
    const fetchMock = mockFetch(
      routes({ extra: (m, p) => (m === 'POST' && p === '/lab/experiments' ? accepted('exp-9') : undefined) }),
    );
    renderWithProviders(<LabPage />);
    const card = (await screen.findAllByTestId('preset-card'))[0]!;
    fireEvent.click(within(card).getByText('Edit manifest'));
    const editor = within(card).getByLabelText('Manifest JSON (advanced)');

    fireEvent.change(editor, { target: { value: '{ "name": "x", ' } });
    fireEvent.click(within(card).getByRole('button', { name: 'Run edited manifest' }));
    expect(within(card).getByTestId('manifest-error')).toHaveTextContent(/Not valid JSON/);
    expect(editor).toHaveAttribute('aria-invalid', 'true');
    expect(postBodies(fetchMock, '/lab/experiments')).toEqual([]);

    const edited = { ...presetA, seed: 99, replicates: 3 };
    fireEvent.change(editor, { target: { value: JSON.stringify(edited) } });
    expect(within(card).queryByTestId('manifest-error')).toBeNull();
    fireEvent.click(within(card).getByRole('button', { name: 'Run edited manifest' }));
    await waitFor(() => expect(postBodies(fetchMock, '/lab/experiments')).toEqual([edited]));
  });
});

describe('LabPage — experiments list and SSE', () => {
  it('lists experiments with short hash and headline metrics', async () => {
    mockFetch(routes());
    renderWithProviders(<LabPage />);
    const row = await screen.findByTestId('experiment-row');
    expect(within(row).getByRole('link', { name: 'NAT calibration sweep' })).toHaveAttribute('href', '/lab/exp-1');
    expect(row).toHaveTextContent('NAT calibration');
    expect(row).toHaveTextContent('completed');
    expect(row).toHaveTextContent('0123456789ab');
    expect(row).not.toHaveTextContent('0123456789abc');
    expect(row).toHaveTextContent('accuracy: 0.912');
    expect(row).toHaveTextContent('ece: 0.043');
  });

  it('lab.progress shows a progress bar; lab.finished clears it, refreshes the list and raises a toast', async () => {
    vi.stubGlobal('EventSource', FakeEventSource);
    let status: ExperimentSummary['status'] = 'running';
    const fetchMock = mockFetch(
      routes({ experiments: () => [summary({ id: 'exp-2', status, output_hash: status === 'running' ? null : 'f'.repeat(64) })] }),
    );
    renderWithProviders(
      <EventsProvider>
        <Notices />
        <LabPage />
      </EventsProvider>,
    );
    await screen.findByTestId('experiment-row');
    const es = FakeEventSource.instances[0]!;

    act(() => es.emit('lab.progress', { id: 'exp-2', phase: 'simulate', done: 3, total: 10 }));
    const progress = await screen.findByTestId('lab-progress');
    expect(progress).toHaveTextContent('simulate: 3 / 10');
    const bar = within(progress).getByLabelText('Experiment in progress');
    expect(bar).toHaveAttribute('max', '10');
    expect(bar).toHaveAttribute('value', '3');

    status = 'completed';
    const before = fetchMock.mock.calls.filter(([u]) => String(u).endsWith('/lab/experiments')).length;
    act(() => es.emit('lab.finished', { id: 'exp-2', status: 'completed', output_hash: 'f'.repeat(64) }));

    await waitFor(() => expect(screen.queryByTestId('lab-progress')).toBeNull());
    expect(await screen.findByText(/Lab experiment finished \(simulated\) · output ffffffffffff\./)).toBeInTheDocument();
    await waitFor(() =>
      expect(fetchMock.mock.calls.filter(([u]) => String(u).endsWith('/lab/experiments')).length).toBeGreaterThan(before),
    );
    await waitFor(() => expect(screen.getByTestId('experiment-row')).toHaveTextContent('completed'));
  });
});

describe('ResultView', () => {
  it('renders the disclaimer, manifest summary, hashes, metrics, calibration, tables and notes', async () => {
    mockFetch((m, p) => (m === 'GET' && p === '/lab/experiments/exp-1' ? jsonResponse(result()) : undefined));
    renderWithProviders(<ResultView id="exp-1" />);
    const view = await screen.findByTestId('lab-result');
    await within(view).findByText('NAT calibration sweep');

    expect(within(view).getByTestId('lab-disclaimer')).toHaveTextContent(LAB_DISCLAIMER);
    const summaryEl = within(view).getByTestId('manifest-summary');
    expect(summaryEl).toHaveTextContent('a'.repeat(64));
    expect(summaryEl).toHaveTextContent('nat-tiers 0.2.0');
    expect(within(view).getByTestId('output-hash')).toHaveTextContent('0123456789abcdef'.repeat(4));

    const metrics = within(view).getByTestId('metrics-table');
    const rows = within(metrics).getAllByTestId('metric-row');
    expect(rows).toHaveLength(3);
    expect(rows[0]).toHaveTextContent('accuracy0.9120.880 – 0.940400');
    expect(rows[1]).toHaveTextContent('ece0.043—400');
    const groups = within(metrics).getAllByTestId('metric-group');
    expect(groups).toHaveLength(2);
    expect(groups[0]).toHaveTextContent('Overall');
    expect(groups[1]).toHaveTextContent('jitter: wifi_busy');
    expect(groups[1]).toHaveTextContent('scenario: cgnat_rfc1918');

    expect(within(view).getAllByTestId('calibration-dot')).toHaveLength(4);
    expect(within(view).getByTestId('ece')).toHaveTextContent('0.043');

    const table = within(view).getByTestId('result-table');
    expect(within(table).getByText('Confusion matrix')).toBeInTheDocument();
    expect(within(table).getAllByRole('columnheader').map((c) => c.textContent)).toEqual(['truth', 'single_nat', 'cgnat']);

    const notes = within(view).getByTestId('lab-notes');
    expect(within(notes).getAllByRole('listitem')).toHaveLength(2);
    expect(notes).toHaveTextContent('output_hash matched');
    expect(within(view).queryByTestId('lab-error')).toBeNull();
  });

  it('shows the error of a failed experiment, no diagram for empty calibration, and the fallback disclaimer', async () => {
    mockFetch((m, p) =>
      m === 'GET' && p === '/lab/experiments/exp-3'
        ? jsonResponse(
            result({ id: 'exp-3', status: 'failed', error: 'generator panicked', calibration: [], metrics: [], disclaimer: '' }),
          )
        : undefined,
    );
    renderWithProviders(<ResultView id="exp-3" />);
    expect(await screen.findByTestId('lab-error')).toHaveTextContent('Experiment failed: generator panicked');
    expect(screen.queryByTestId('reliability-diagram')).toBeNull();
    expect(screen.getByTestId('lab-disclaimer')).toHaveTextContent(LAB_DISCLAIMER);
  });

  it('404 says the experiment does not exist', async () => {
    mockFetch(() => problem(404, 'not-found', 'Not found'));
    renderWithProviders(<ResultView id="nope" />);
    expect(await screen.findByText('No experiment with this id.')).toBeInTheDocument();
  });

  it('Re-run POSTs to /rerun and links to the new result', async () => {
    const fetchMock = mockFetch((m, p) => {
      if (m === 'GET' && p === '/lab/experiments/exp-1') return jsonResponse(result());
      if (m === 'POST' && p === '/lab/experiments/exp-1/rerun') return accepted('exp-10');
      if (m === 'GET' && p === '/lab/experiments') return jsonResponse({ items: [] });
      return undefined;
    });
    renderWithProviders(<ResultView id="exp-1" />);
    fireEvent.click(await screen.findByRole('button', { name: 'Re-run to check reproducibility' }));
    const started = await screen.findByTestId('rerun-started');
    expect(within(started).getByRole('link', { name: 'Open the new result' })).toHaveAttribute('href', '/lab/exp-10');
    expect(postBodies(fetchMock, '/lab/experiments/exp-1/rerun')).toEqual([undefined]);
    expect(screen.getByRole('button', { name: 'Re-run to check reproducibility' })).toBeDisabled();
  });
});
