import { useCallback, useRef, useState } from 'react';

/**
 * Guards actions against double clicks: while the action for a key is running,
 * `run` ignores further calls with that key. The ref blocks a second click even
 * before React has rendered the disabled button.
 */
export function useBusyKeys() {
  const running = useRef(new Set<string>());
  const [busy, setBusy] = useState<ReadonlySet<string>>(new Set());

  const run = useCallback(async (key: string, action: () => Promise<void>) => {
    if (running.current.has(key)) return;
    running.current.add(key);
    setBusy(new Set(running.current));
    try {
      await action();
    } finally {
      running.current.delete(key);
      setBusy(new Set(running.current));
    }
  }, []);

  return { isBusy: (key: string) => busy.has(key), run };
}
