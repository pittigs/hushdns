import { StrictMode } from 'react';
import { describe, expect, it, vi } from 'vitest';
import { act, renderHook } from '@testing-library/react';
import { FakeWebSocket, installAdminMocks, queries } from '../../test/fixtures';
import { useLiveQueries } from './useLiveQueries';

describe('useLiveQueries', () => {
  it('ignores a replaced socket that closes late', () => {
    installAdminMocks();
    const onQuery = vi.fn();
    // StrictMode mounts twice, so the first socket is replaced by the second.
    const { result } = renderHook(() => useLiveQueries(onQuery, vi.fn()), { wrapper: StrictMode });
    const [oldSocket, newSocket] = FakeWebSocket.instances;
    act(() => newSocket.onopen?.());
    expect(result.current).toBe(true);
    act(() => {
      oldSocket.onclose?.();
      oldSocket.emit(queries[0]);
    });
    expect(result.current).toBe(true);
    expect(onQuery).not.toHaveBeenCalled();
  });

  it('keeps the socket when the callbacks change and calls the latest one', () => {
    installAdminMocks();
    const first = vi.fn();
    const second = vi.fn();
    const { rerender } = renderHook(({ cb }) => useLiveQueries(cb, vi.fn()), {
      initialProps: { cb: first },
    });
    rerender({ cb: second });
    expect(FakeWebSocket.instances).toHaveLength(1);
    act(() => FakeWebSocket.instances[0].emit(queries[0]));
    expect(first).not.toHaveBeenCalled();
    expect(second).toHaveBeenCalledTimes(1);
  });
});
