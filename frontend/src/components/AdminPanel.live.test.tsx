import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, fireEvent, render, screen } from '@testing-library/react';
import AdminPanel from './AdminPanel';
import type { QueryRecord } from '../api';
import type { MockResponseInit } from '../test/fetchMock';
import { FakeWebSocket, installAdminMocks, queries, stats } from '../test/fixtures';

type FetchMock = ReturnType<typeof installAdminMocks>;

beforeEach(() => {
  vi.useFakeTimers();
});
afterEach(() => {
  vi.useRealTimers();
});

const advance = (ms: number) => act(() => vi.advanceTimersByTimeAsync(ms));

async function renderPanel() {
  render(<AdminPanel onOpenPortal={vi.fn()} onUnauthorized={vi.fn()} />);
  await advance(0);
}

async function openLog() {
  await renderPanel();
  fireEvent.click(screen.getByRole('tab', { name: /Live Query-Log/ }));
}

function paths(fetchMock: FetchMock): string[] {
  return fetchMock.mock.calls.map(([url]) => String(url).split('?')[0]);
}

const countOf = (fetchMock: FetchMock, path: string) =>
  paths(fetchMock).filter((p) => p === path).length;

function liveEvent(overrides: Partial<QueryRecord> = {}): QueryRecord {
  const { id: _id, ...event } = queries[0];
  return { ...event, timestamp: '2026-12-11T12:00:00.5Z', domain: 'live.example.net', ...overrides };
}

async function emit(...events: QueryRecord[]) {
  await act(async () => {
    const socket = FakeWebSocket.instances[FakeWebSocket.instances.length - 1];
    events.forEach((ev) => socket.emit(ev));
  });
}

const type = (value: string) =>
  fireEvent.change(screen.getByLabelText('Query-Log durchsuchen'), { target: { value } });
const filterStatus = (value: string) =>
  fireEvent.change(screen.getByLabelText('Nach Status filtern'), { target: { value } });

/** Route whose responses are answered by hand, in any order. */
function manualRoute() {
  const pending: { url: string; answer: (res: MockResponseInit) => Promise<void> }[] = [];
  const route = (url: string) =>
    new Promise<MockResponseInit>((resolve) => {
      pending.push({
        url,
        answer: async (res) => {
          resolve(res);
          await advance(0);
        },
      });
    });
  return { pending, route };
}

describe('Request load (#31)', () => {
  it('throttles stats requests: 100 live events cause one', async () => {
    const fetchMock = installAdminMocks();
    await renderPanel();
    fetchMock.mockClear();
    await emit(...Array.from({ length: 100 }, (_, i) => liveEvent({ domain: `d${i}.example` })));
    await advance(0);
    expect(countOf(fetchMock, '/api/stats')).toBe(0);
    await advance(2000);
    expect(countOf(fetchMock, '/api/stats')).toBe(1);
  });

  it('typing loads only the query log, once and after a pause', async () => {
    const fetchMock = installAdminMocks();
    await openLog();
    fetchMock.mockClear();
    for (const text of ['t', 'tr', 'tra', 'trac', 'track']) {
      type(text);
      await advance(50);
    }
    expect(fetchMock).not.toHaveBeenCalled();
    await advance(300);
    expect(fetchMock.mock.calls.map(([url]) => url)).toEqual([
      '/api/queries?limit=150&search=track',
    ]);
  });

  it('ignores an old search response that arrives after the newer one', async () => {
    const { pending, route } = manualRoute();
    installAdminMocks({ '/api/queries': route });
    await openLog();
    await pending[0].answer({ body: queries });
    type('old');
    await advance(300);
    type('new');
    await advance(300);
    expect(pending.map((p) => p.url.split('search=')[1])).toEqual([undefined, 'old', 'new']);

    await pending[2].answer({ body: [{ ...queries[0], id: 3, domain: 'new.example' }] });
    await pending[1].answer({ body: [{ ...queries[0], id: 2, domain: 'old.example' }] });
    expect(screen.getByText('new.example')).toBeInTheDocument();
    expect(screen.queryByText('old.example')).not.toBeInTheDocument();
  });

  it('ignores stats requested before pausing that arrive afterwards', async () => {
    const { pending, route } = manualRoute();
    installAdminMocks({ '/api/stats': route });
    await renderPanel();
    await pending[0].answer({ body: stats });
    await advance(5000); // the poll starts a request that stays open

    fireEvent.click(screen.getByRole('button', { name: /Schutz aktiv/ }));
    await advance(0);
    expect(pending).toHaveLength(3);
    // Old response first: it must not undo the change either.
    await pending[1].answer({ body: stats });
    expect(screen.getByRole('button', { name: /Blocking pausiert/ })).toBeInTheDocument();
    await pending[2].answer({ body: { ...stats, blocking_paused: true } });
    expect(screen.getByRole('button', { name: /Blocking pausiert/ })).toBeInTheDocument();
  });

  it('ignores an old stats response that arrives after a newer one', async () => {
    const { pending, route } = manualRoute();
    installAdminMocks({ '/api/stats': route });
    await renderPanel();
    await advance(5000);
    await pending[1].answer({ body: { ...stats, blocking_paused: true } });
    await pending[0].answer({ body: stats });
    expect(screen.getByRole('button', { name: /Blocking pausiert/ })).toBeInTheDocument();
  });
});

describe('Live query log (#32)', () => {
  it('adds only live events that match search and status filter', async () => {
    installAdminMocks();
    await openLog();
    filterStatus('blocked');
    type('Example.NET');
    await advance(300);
    await emit(
      liveEvent({ domain: 'match.example.net' }),
      liveEvent({ domain: 'wrong-status.example.net', status: 'cached' }),
      liveEvent({ domain: 'wrong-search.example.org' })
    );
    expect(screen.getByText('match.example.net')).toBeInTheDocument();
    expect(screen.queryByText('wrong-status.example.net')).not.toBeInTheDocument();
    expect(screen.queryByText('wrong-search.example.org')).not.toBeInTheDocument();
  });

  it('keeps rows and keyboard focus when new events arrive', async () => {
    installAdminMocks();
    await openLog();
    const button = screen.getByRole('button', { name: 'Erlauben: tracker.example.net' });
    button.focus();
    await emit(liveEvent({ domain: 'a.example' }), liveEvent({ domain: 'b.example' }));
    expect(screen.getByText('b.example')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Erlauben: tracker.example.net' })).toBe(button);
    expect(button).toHaveFocus();
  });

  it('reloads after a reconnect without duplicating live rows', async () => {
    const live = liveEvent();
    let stored = queries;
    const fetchMock = installAdminMocks({ '/api/queries': () => ({ body: stored }) });
    await openLog();
    await act(async () => FakeWebSocket.instances[0].onopen?.());
    await emit(live);
    const row = screen.getByText('live.example.net').closest('tr');

    await act(async () => FakeWebSocket.instances[0].onclose?.());
    expect(screen.getByText('Verbinde…')).toBeInTheDocument();
    // Stored meanwhile: the live event (in the log's own timestamp format) and a missed one.
    stored = [
      { ...live, id: 3, domain: 'missed.example', timestamp: '2026-12-11T12:00:02+00:00' },
      { ...live, id: 2, timestamp: '2026-12-11T12:00:00.5+00:00' },
      ...queries,
    ];
    await advance(3000);
    expect(FakeWebSocket.instances).toHaveLength(2);
    fetchMock.mockClear();
    await act(async () => FakeWebSocket.instances[1].onopen?.());
    await advance(1000);

    expect(countOf(fetchMock, '/api/queries')).toBe(1);
    expect(screen.getByText('Live verbunden')).toBeInTheDocument();
    expect(screen.getByText('missed.example')).toBeInTheDocument();
    expect(screen.getAllByText('live.example.net')).toHaveLength(1);
    expect(screen.getByText('live.example.net').closest('tr')).toBe(row);
  });
});
