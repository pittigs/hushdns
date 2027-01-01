import { useCallback, useEffect, useRef, useState } from 'react';
import { api, QueryRecord } from '../../api';
import {
  addLiveRow,
  LogRow,
  matchesFilter,
  mergeServerRows,
  QUERY_LOAD_LIMIT,
  QueryFilter,
} from './queryLog';
import type { LoadData } from './useDataLoader';

export const SEARCH_DEBOUNCE_MS = 300;
/** Live events kept regardless of the filter, for when the filter changes. */
const RECENT_EVENTS = 50;

/** Query log entries plus their search/status filter; merges live events into the loaded list. */
export function useQueryLog(load: LoadData) {
  const [rows, setRows] = useState<LogRow[]>([]);
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState('all');

  const filterRef = useRef<QueryFilter>({ search, status: statusFilter });
  filterRef.current = { search, status: statusFilter };
  const requestRef = useRef<AbortController | null>(null);
  const recentRef = useRef<LogRow[]>([]);
  const liveCounter = useRef(0);

  /** Load with the current filter; replaces any request still in flight. */
  const reload = useCallback(() => {
    requestRef.current?.abort();
    const request = new AbortController();
    requestRef.current = request;
    const filter = filterRef.current;
    return load({
      key: 'queries',
      fallback: 'Query-Log konnte nicht geladen werden.',
      signal: request.signal,
      fetch: () =>
        api.getQueries(QUERY_LOAD_LIMIT, filter.search, filter.status, request.signal),
      apply: (stored) => {
        const recent = recentRef.current;
        setRows((prev) => {
          const shown = new Set(prev.map((r) => r.key));
          const local = [...recent.filter((r) => !shown.has(r.key)), ...prev];
          return mergeServerRows(stored, local, filter);
        });
      },
    });
  }, [load]);

  // Typing waits for a pause; the first load and a status change run at once.
  const loadedSearch = useRef(search);
  useEffect(() => {
    let timer: number | undefined;
    if (loadedSearch.current === search) {
      void reload();
    } else {
      loadedSearch.current = search;
      timer = window.setTimeout(() => void reload(), SEARCH_DEBOUNCE_MS);
    }
    return () => {
      window.clearTimeout(timer);
      requestRef.current?.abort();
    };
  }, [search, statusFilter, reload]);

  const addLive = useCallback((ev: QueryRecord) => {
    liveCounter.current += 1;
    const row: LogRow = { ...ev, key: `live-${liveCounter.current}`, seenLive: true };
    recentRef.current = [row, ...recentRef.current].slice(0, RECENT_EVENTS);
    if (matchesFilter(row, filterRef.current)) {
      setRows((prev) => addLiveRow(prev, row));
    }
  }, []);

  return { rows, search, setSearch, statusFilter, setStatusFilter, reload, addLive };
}
