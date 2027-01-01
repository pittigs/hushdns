import type { QueryRecord } from '../../api';

/** Entries requested from the server. */
export const QUERY_LOAD_LIMIT = 150;
/** Entries kept in the table, including live ones. */
export const MAX_LOG_ROWS = 200;

/** A query log entry with a React key that survives live updates and reloads. */
export interface LogRow extends QueryRecord {
  key: string;
  /** True once the WebSocket delivered this entry. */
  seenLive: boolean;
}

export interface QueryFilter {
  search: string;
  status: string;
}

/** Same rules as the server: search in domain, IP and MAC, exact status. */
export function matchesFilter(q: QueryRecord, { search, status }: QueryFilter): boolean {
  if (status && status !== 'all' && q.status !== status) return false;
  const needle = search.trim().toLowerCase();
  if (!needle) return true;
  return [q.domain, q.client_ip, q.client_mac ?? ''].some((v) => v.toLowerCase().includes(needle));
}

/**
 * Live events carry no id, so they are matched to stored entries by content.
 * The server writes UTC as "Z" in live events but as "+00:00" in the log.
 */
function fingerprint(q: QueryRecord): string {
  const timestamp = q.timestamp.replace(/\+00:00$/, 'Z');
  return [timestamp, q.domain, q.query_type, q.client_ip, q.status].join('|');
}

function timeOf(q: QueryRecord): number {
  return Date.parse(q.timestamp) || 0;
}

/** Put a live entry on top, unless a reload already delivered the same entry. */
export function addLiveRow(rows: LogRow[], row: LogRow): LogRow[] {
  const print = fingerprint(row);
  const known = rows.findIndex(
    (r) => r.id !== undefined && !r.seenLive && fingerprint(r) === print
  );
  if (known >= 0) {
    return rows.map((r, idx) => (idx === known ? { ...r, seenLive: true } : r));
  }
  return [row, ...rows].slice(0, MAX_LOG_ROWS);
}

/**
 * Combine a server response with the local rows: known entries keep their key,
 * and live entries the server has not stored yet (it writes in batches) stay.
 */
export function mergeServerRows(
  stored: QueryRecord[],
  local: LogRow[],
  filter: QueryFilter
): LogRow[] {
  const byId = new Map<number, LogRow>();
  const liveByPrint = new Map<string, LogRow[]>();
  for (const row of local) {
    if (row.id !== undefined) {
      byId.set(row.id, row);
      continue;
    }
    const print = fingerprint(row);
    const same = liveByPrint.get(print);
    if (same) same.push(row);
    else liveByPrint.set(print, [row]);
  }

  const rows = stored.map((q, idx): LogRow => {
    // Always take the live row of this entry out, or it would show up twice.
    const live = liveByPrint.get(fingerprint(q))?.shift();
    const known = (q.id !== undefined ? byId.get(q.id) : undefined) ?? live;
    return {
      ...q,
      key: known?.key ?? `stored-${q.id ?? `row-${idx}`}`,
      seenLive: known?.seenLive ?? false,
    };
  });

  // A full response was cut off: anything older than its last entry is out of range.
  const oldest = stored.length >= QUERY_LOAD_LIMIT ? timeOf(stored[stored.length - 1]) : 0;
  const notStored = [...liveByPrint.values()]
    .flat()
    .filter((row) => matchesFilter(row, filter) && timeOf(row) >= oldest);
  if (notStored.length === 0) return rows;
  return [...notStored, ...rows].sort((a, b) => timeOf(b) - timeOf(a)).slice(0, MAX_LOG_ROWS);
}
