import React from 'react';
import { Search } from 'lucide-react';
import { api, QueryRecord } from '../../api';
import type { LogRow } from './queryLog';
import type { AdminTabContext } from './types';
import { formatMs } from '../../format';
import { btnDangerSm, btnSecondarySm, input, panel, table, tbody, td, th, thead } from '../ui';

interface QueryLogTabProps extends AdminTabContext {
  queries: LogRow[];
  search: string;
  onSearchChange: (value: string) => void;
  statusFilter: string;
  onStatusFilterChange: (value: string) => void;
  /** Reload rules + stats after a quick rule was added. */
  onRulesChanged: () => Promise<unknown>;
}

export default function QueryLogTab({
  queries,
  search,
  onSearchChange,
  statusFilter,
  onStatusFilterChange,
  onRulesChanged,
  showToast,
  reportError,
}: QueryLogTabProps) {
  const handleQuickRule = async (domain: string, ruleType: 'block' | 'allow') => {
    try {
      await api.addRule(domain, ruleType);
      await onRulesChanged();
      showToast(
        ruleType === 'block'
          ? `${domain} zur Blacklist hinzugefügt`
          : `${domain} zur Whitelist hinzugefügt`
      );
    } catch (e) {
      reportError(e, 'Regel konnte nicht gespeichert werden.');
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-3">
        <div className="relative min-w-[240px] flex-1">
          <label htmlFor="query-search" className="sr-only">
            Query-Log durchsuchen
          </label>
          <Search
            className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-muted"
            aria-hidden="true"
          />
          <input
            id="query-search"
            type="search"
            value={search}
            onChange={(e) => onSearchChange(e.target.value)}
            placeholder="Domain, IP oder MAC suchen…"
            className={`${input} w-full pl-9`}
          />
        </div>
        <label htmlFor="query-status-filter" className="sr-only">
          Nach Status filtern
        </label>
        <select
          id="query-status-filter"
          value={statusFilter}
          onChange={(e) => onStatusFilterChange(e.target.value)}
          className={input}
        >
          <option value="all">Alle Status</option>
          <option value="blocked">Blockiert</option>
          <option value="bypassed">Bypass</option>
          <option value="cached">Cache-Hit</option>
          <option value="forwarded">Upstream</option>
          <option value="local">Lokal-DNS</option>
          <option value="error">Fehler</option>
        </select>
      </div>

      <div className={`${panel} overflow-x-auto`}>
        <table className={table}>
          <thead className={thead}>
            <tr>
              <th className={th}>Zeit</th>
              <th className={th}>Domain</th>
              <th className={th}>Typ</th>
              <th className={th}>Client (IP / MAC)</th>
              <th className={th}>Status</th>
              <th className={`${th} text-right`}>Latenz</th>
              <th className={`${th} text-right`}>Aktion</th>
            </tr>
          </thead>
          <tbody className={tbody}>
            {queries.length === 0 ? (
              <tr>
                <td colSpan={7} className="px-4 py-8 text-center text-muted">
                  Keine Einträge gefunden.
                </td>
              </tr>
            ) : (
              queries.map((q) => (
                <tr key={q.key} className="hover:bg-paper/60">
                  <td className={`${td} whitespace-nowrap font-mono tabular-nums text-muted`}>
                    {new Date(q.timestamp).toLocaleTimeString('de-DE')}
                  </td>
                  <td className={`${td} max-w-xs truncate font-mono text-ink`}>{q.domain}</td>
                  <td className={`${td} font-mono text-muted`}>{q.query_type}</td>
                  <td className={`${td} font-mono text-ink`}>
                    <div>{q.client_ip}</div>
                    {q.client_mac && <div className="text-xs text-muted">{q.client_mac}</div>}
                  </td>
                  <td className={`${td} whitespace-nowrap`}>
                    <StatusBadge status={q.status} />
                  </td>
                  <td className={`${td} whitespace-nowrap text-right font-mono tabular-nums text-muted`}>
                    {formatMs(q.latency_ms)}
                  </td>
                  <td className={`${td} whitespace-nowrap text-right`}>
                    {q.status === 'blocked' ? (
                      <button
                        type="button"
                        onClick={() => handleQuickRule(q.domain, 'allow')}
                        aria-label={`Erlauben: ${q.domain}`}
                        className={btnSecondarySm}
                      >
                        Erlauben
                      </button>
                    ) : (
                      <button
                        type="button"
                        onClick={() => handleQuickRule(q.domain, 'block')}
                        aria-label={`Blockieren: ${q.domain}`}
                        className={btnDangerSm}
                      >
                        Blockieren
                      </button>
                    )}
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}

const STATUS_DOT: Record<QueryRecord['status'], string> = {
  blocked: 'bg-signal',
  bypassed: 'bg-chart-3',
  cached: 'bg-brand',
  forwarded: 'bg-chart-1',
  local: 'bg-chart-2',
  error: 'bg-danger',
};

const STATUS_LABEL: Record<QueryRecord['status'], string> = {
  blocked: 'Blockiert',
  bypassed: 'Bypass',
  cached: 'Cache-Hit',
  forwarded: 'Upstream',
  local: 'Lokal-DNS',
  error: 'Fehler',
};

/** Dot in the series colour used by the dashboard chart + label. */
function StatusBadge({ status }: { status: QueryRecord['status'] }) {
  return (
    <span
      className={`inline-flex items-center gap-1.5 text-sm ${
        status === 'blocked' ? 'text-signal' : status === 'error' ? 'text-danger' : 'text-ink'
      }`}
    >
      <span aria-hidden="true" className={`inline-block h-2 w-2 rounded-full ${STATUS_DOT[status]}`} />
      {STATUS_LABEL[status]}
    </span>
  );
}
