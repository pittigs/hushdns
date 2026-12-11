import { useEffect, useState } from 'react';
import type { QueryRecord } from '../../api';

/**
 * Connects to the live query WebSocket. Authentication happens via the session
 * cookie only – never append a token to this URL.
 */
export function useLiveQueries(onQuery: (ev: QueryRecord) => void) {
  const [wsConnected, setWsConnected] = useState(false);

  useEffect(() => {
    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const wsUrl = `${proto}//${window.location.host}/api/ws`;
    let ws: WebSocket | null = null;
    let reconnectTimer: number | null = null;
    let closedByCleanup = false;

    const connect = () => {
      ws = new WebSocket(wsUrl);
      ws.onopen = () => setWsConnected(true);
      ws.onclose = () => {
        setWsConnected(false);
        if (!closedByCleanup) {
          reconnectTimer = window.setTimeout(connect, 3000);
        }
      };
      ws.onmessage = (event) => {
        try {
          const ev: QueryRecord = JSON.parse(event.data);
          onQuery(ev);
        } catch {
          // ignore
        }
      };
    };

    connect();
    return () => {
      closedByCleanup = true;
      if (reconnectTimer) clearTimeout(reconnectTimer);
      ws?.close();
    };
  }, [onQuery]);

  return wsConnected;
}
