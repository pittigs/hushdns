import React from 'react';
import { Ban, CheckCircle2, Search } from 'lucide-react';
import { api, QueryRecord } from '../../api';
import type { AdminTabContext } from './types';

interface QueryLogTabProps extends AdminTabContext {
  queries: QueryRecord[];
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
            className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-400"
            aria-hidden="true"
          />
          <input
            id="query-search"
            type="search"
            value={search}
            onChange={(e) => onSearchChange(e.target.value)}
            placeholder="Domain, IP oder MAC suchen…"
            className="w-full rounded-lg border border-slate-800 bg-slate-900 py-2 pl-9 pr-3 text-sm text-slate-100 placeholder:text-slate-500 focus:border-emerald-500 focus:outline-none"
          />
        </div>
        <label htmlFor="query-status-filter" className="sr-only">
          Nach Status filtern
        </label>
        <select
          id="query-status-filter"
          value={statusFilter}
          onChange={(e) => onStatusFilterChange(e.target.value)}
          className="rounded-lg border border-slate-800 bg-slate-900 px-3 py-2 text-sm text-slate-200 focus:border-emerald-500 focus:outline-none"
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

      <div className="overflow-x-auto rounded-2xl border border-slate-800 bg-slate-900/60">
        <table className="w-full text-left text-sm">
          <thead className="border-b border-slate-800 bg-slate-900 text-xs uppercase text-slate-400">
            <tr>
              <th className="px-4 py-3">Zeit</th>
              <th className="px-4 py-3">Domain</th>
              <th className="px-4 py-3">Typ</th>
              <th className="px-4 py-3">Client (IP / MAC)</th>
              <th className="px-4 py-3">Status</th>
              <th className="px-4 py-3 text-right">Latenz</th>
              <th className="px-4 py-3 text-right">Aktion</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {queries.length === 0 ? (
              <tr>
                <td colSpan={7} className="px-4 py-8 text-center text-slate-400">
                  Keine Einträge gefunden.
                </td>
              </tr>
            ) : (
              queries.map((q, idx) => (
                <tr key={`${q.timestamp}-${q.domain}-${idx}`} className="hover:bg-slate-800/40">
                  <td className="whitespace-nowrap px-4 py-2.5 font-mono text-xs text-slate-400">
                    {new Date(q.timestamp).toLocaleTimeString('de-DE')}
                  </td>
                  <td className="max-w-xs truncate px-4 py-2.5 font-mono text-xs text-slate-100">
                    {q.domain}
                  </td>
                  <td className="px-4 py-2.5 font-mono text-xs text-slate-400">{q.query_type}</td>
                  <td className="px-4 py-2.5 font-mono text-xs text-slate-300">
                    <div>{q.client_ip}</div>
                    {q.client_mac && (
                      <div className="text-[11px] text-slate-400">{q.client_mac}</div>
                    )}
                  </td>
                  <td className="px-4 py-2.5">
                    <StatusBadge status={q.status} />
                  </td>
                  <td className="whitespace-nowrap px-4 py-2.5 text-right font-mono text-xs text-slate-300">
                    {q.latency_ms.toFixed(2)} ms
                  </td>
                  <td className="whitespace-nowrap px-4 py-2.5 text-right">
                    {q.status === 'blocked' ? (
                      <button
                        onClick={() => handleQuickRule(q.domain, 'allow')}
                        aria-label={`Erlauben: ${q.domain}`}
                        className="inline-flex items-center gap-1 rounded-md bg-emerald-500/15 px-2 py-1 text-xs font-medium text-emerald-300 hover:bg-emerald-500/25"
                      >
                        <CheckCircle2 className="h-3.5 w-3.5" /> Erlauben
                      </button>
                    ) : (
                      <button
                        onClick={() => handleQuickRule(q.domain, 'block')}
                        aria-label={`Blockieren: ${q.domain}`}
                        className="inline-flex items-center gap-1 rounded-md bg-rose-500/15 px-2 py-1 text-xs font-medium text-rose-300 hover:bg-rose-500/25"
                      >
                        <Ban className="h-3.5 w-3.5" /> Blockieren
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

function StatusBadge({ status }: { status: QueryRecord['status'] }) {
  const styles: Record<QueryRecord['status'], string> = {
    blocked: 'bg-rose-500/15 text-rose-300 ring-rose-500/30',
    bypassed: 'bg-amber-500/15 text-amber-300 ring-amber-500/30',
    cached: 'bg-emerald-500/15 text-emerald-300 ring-emerald-500/30',
    forwarded: 'bg-sky-500/15 text-sky-300 ring-sky-500/30',
    local: 'bg-indigo-500/15 text-indigo-300 ring-indigo-500/30',
    error: 'bg-amber-500/15 text-amber-300 ring-amber-500/30',
  };
  const labels: Record<QueryRecord['status'], string> = {
    blocked: 'Blockiert',
    bypassed: 'Bypass',
    cached: 'Cache-Hit',
    forwarded: 'Upstream',
    local: 'Lokal-DNS',
    error: 'Fehler',
  };
  return (
    <span
      className={`inline-flex rounded-full px-2 py-0.5 text-xs font-medium ring-1 ${styles[status]}`}
    >
      {labels[status]}
    </span>
  );
}
