import { describe, expect, it } from 'vitest';
import type { QueryRecord } from '../../api';
import { queries } from '../../test/fixtures';
import { addLiveRow, LogRow, matchesFilter, mergeServerRows, QUERY_LOAD_LIMIT } from './queryLog';

const ALL = { search: '', status: 'all' };
const at = (second: number) => `2026-12-11T12:00:${String(second).padStart(2, '0')}Z`;

function stored(id: number, second: number): QueryRecord {
  return { ...queries[0], id, timestamp: at(second) };
}
function live(key: string, second: number): LogRow {
  return { ...queries[0], id: undefined, timestamp: at(second), key, seenLive: true };
}

describe('matchesFilter', () => {
  it('searches domain, IP and MAC regardless of case', () => {
    for (const search of ['TRACKER', '168.1.20', 'AA:BB', ' tracker ']) {
      expect(matchesFilter(queries[0], { search, status: 'blocked' })).toBe(true);
    }
    expect(matchesFilter(queries[0], { search: 'nope', status: 'all' })).toBe(false);
    expect(matchesFilter(queries[0], { search: '', status: 'cached' })).toBe(false);
  });
});

describe('mergeServerRows', () => {
  it('keeps the key of a live row over several reloads', () => {
    const first = mergeServerRows([stored(2, 2)], [live('live-1', 2)], ALL);
    const second = mergeServerRows([stored(3, 3), stored(2, 2)], first, ALL);
    expect(second.map((r) => r.key)).toEqual(['stored-3', 'live-1']);
  });

  it('keeps live rows that are not stored yet, in time order', () => {
    const rows = mergeServerRows([stored(3, 3), stored(1, 1)], [live('live-2', 2)], ALL);
    expect(rows.map((r) => r.key)).toEqual(['stored-3', 'live-2', 'stored-1']);
  });

  it('does not list an entry twice when its live event came after a reload', () => {
    const loaded = mergeServerRows([stored(1, 1)], [], ALL);
    const event = live('live-1', 1);
    const shown = addLiveRow(loaded, event);
    // The next reload also passes the recent live events
    const rows = mergeServerRows([stored(1, 1)], [event, ...shown], ALL);
    expect(rows.map((r) => r.key)).toEqual(['stored-1']);
  });

  it('drops live rows that do not match the filter or are older than a full response', () => {
    expect(
      mergeServerRows([], [live('live-1', 1)], { search: '', status: 'cached' })
    ).toEqual([]);
    const full = Array.from({ length: QUERY_LOAD_LIMIT }, (_, i) => stored(500 - i, 30));
    expect(mergeServerRows(full, [live('live-1', 1)], ALL)).toHaveLength(QUERY_LOAD_LIMIT);
  });
});

describe('addLiveRow', () => {
  it('does not add an event that a reload already delivered', () => {
    const rows = mergeServerRows([stored(1, 1)], [], ALL);
    const once = addLiveRow(rows, live('live-1', 1));
    expect(once.map((r) => r.key)).toEqual(['stored-1']);
    // A second identical event is a different query.
    expect(addLiveRow(once, live('live-2', 1))).toHaveLength(2);
  });
});
