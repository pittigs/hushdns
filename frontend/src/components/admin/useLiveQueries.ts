import { useEffect, useRef, useState } from 'react';
import type { QueryRecord } from '../../api';

const RECONNECT_DELAY_MS = 3000;
/** The server stores events in batches (every 500 ms); wait until missed ones are in the log. */
export const RELOAD_DELAY_MS = 1000;

/**
 * Connects to the live query WebSocket. Authentication happens via the session
 * cookie only – never append a token to this URL.
 *
 * `onReconnect` runs shortly after a connection was re-established, so the
 * caller can load the events missed in between.
 */
export function useLiveQueries(onQuery: (ev: QueryRecord) => void, onReconnect: () => void) {
  const [wsConnected, setWsConnected] = useState(false);
  // Refs: changed callbacks must not open a new socket.
  const onQueryRef = useRef(onQuery);
  const onReconnectRef = useRef(onReconnect);
  useEffect(() => {
    onQueryRef.current = onQuery;
    onReconnectRef.current = onReconnect;
  });

  useEffect(() => {
    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const wsUrl = `${proto}//${window.location.host}/api/ws`;
    let current: WebSocket | null = null;
    let reconnectTimer: number | undefined;
    let reloadTimer: number | undefined;

    const connect = (isReconnect: boolean) => {
      const socket = new WebSocket(wsUrl);
      current = socket;
      // Every handler ignores sockets that were replaced or cleaned up.
      socket.onopen = () => {
        if (socket !== current) return;
        setWsConnected(true);
        if (isReconnect) {
          reloadTimer = window.setTimeout(() => onReconnectRef.current(), RELOAD_DELAY_MS);
        }
      };
      socket.onclose = () => {
        if (socket !== current) return;
        setWsConnected(false);
        window.clearTimeout(reloadTimer);
        reconnectTimer = window.setTimeout(() => connect(true), RECONNECT_DELAY_MS);
      };
      socket.onmessage = (event) => {
        if (socket !== current) return;
        let ev: QueryRecord;
        try {
          ev = JSON.parse(event.data);
        } catch {
          return;
        }
        onQueryRef.current(ev);
      };
    };

    connect(false);
    return () => {
      const socket = current;
      current = null;
      window.clearTimeout(reconnectTimer);
      window.clearTimeout(reloadTimer);
      socket?.close();
    };
  }, []);

  return wsConnected;
}
