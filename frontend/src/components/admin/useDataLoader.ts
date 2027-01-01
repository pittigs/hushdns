import { useCallback, useRef, useState } from 'react';
import { UnauthorizedError } from '../../api';
import { describeApiError } from '../../errors';

export type DataKey = 'stats' | 'queries' | 'rules' | 'lists' | 'bypasses';

export interface LoadRequest<T> {
  key: DataKey;
  /** German message shown when loading fails. */
  fallback: string;
  fetch: () => Promise<T>;
  apply: (data: T) => void;
  /** An aborted request is dropped silently, whatever it returns. */
  signal?: AbortSignal;
}

export type LoadData = <T>(request: LoadRequest<T>) => Promise<void>;

/**
 * Runs the panel's loaders and records their loaded/error state per data key.
 * Requests are numbered: once a newer one has settled, an older response
 * (or error) for the same key is discarded.
 */
export function useDataLoader(onUnauthorized: () => void) {
  const [loaded, setLoaded] = useState<Partial<Record<DataKey, boolean>>>({});
  const [loadErrors, setLoadErrors] = useState<Partial<Record<DataKey, string>>>({});
  const issued = useRef<Partial<Record<DataKey, number>>>({});
  const settled = useRef<Partial<Record<DataKey, number>>>({});

  const load = useCallback<LoadData>(
    async ({ key, fallback, fetch, apply, signal }) => {
      const ticket = (issued.current[key] ?? 0) + 1;
      issued.current[key] = ticket;
      const isStale = () => Boolean(signal?.aborted) || ticket <= (settled.current[key] ?? 0);
      try {
        const data = await fetch();
        if (isStale()) return;
        settled.current[key] = ticket;
        apply(data);
        setLoaded((prev) => (prev[key] ? prev : { ...prev, [key]: true }));
        setLoadErrors((prev) => {
          if (!(key in prev)) return prev;
          const next = { ...prev };
          delete next[key];
          return next;
        });
      } catch (e) {
        if (isStale()) return;
        settled.current[key] = ticket;
        if (e instanceof UnauthorizedError) {
          onUnauthorized();
          return;
        }
        const message = describeApiError(e, fallback);
        setLoadErrors((prev) => (prev[key] === message ? prev : { ...prev, [key]: message }));
      }
    },
    [onUnauthorized]
  );

  /** Drop all requests in flight for `key`, e.g. because a change made them outdated. */
  const discardPending = useCallback((key: DataKey) => {
    settled.current[key] = issued.current[key] ?? 0;
  }, []);

  return { loaded, loadErrors, load, discardPending };
}
