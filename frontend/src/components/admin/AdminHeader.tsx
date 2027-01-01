import React from 'react';
import { LogOut } from 'lucide-react';
import type { DashboardStats } from '../../api';
import { Wordmark } from '../brand/Logo';
import { btnSecondarySm } from '../ui';

export type AdminTab = 'dashboard' | 'bypasses' | 'logs' | 'rules' | 'lists' | 'settings';

/** id of the element that renders the active tab's content (see AdminPanel). */
export const ADMIN_TABPANEL_ID = 'admin-tabpanel';

interface AdminHeaderProps {
  tab: AdminTab;
  onTabChange: (tab: AdminTab) => void;
  stats: DashboardStats | null;
  /** The last stats request failed, so `stats` may be outdated. */
  statsFailed: boolean;
  wsConnected: boolean;
  pendingCount: number;
  onOpenPortal: () => void;
  onTogglePause: () => void;
  onLogout: () => void;
}

const PROTECTION = {
  active: {
    label: 'Schutz aktiv',
    hint: 'klicken zum Pausieren',
    action: 'Klicken zum Pausieren',
    dot: 'bg-ok',
  },
  paused: {
    label: 'Blocking pausiert',
    hint: 'klicken zum Fortsetzen',
    action: 'Klicken zum Fortsetzen',
    dot: 'bg-warn',
  },
  unknown: {
    label: 'Status unbekannt',
    hint: 'noch keine aktuelle Antwort vom Server',
    action: 'Noch keine aktuelle Antwort vom Server',
    dot: 'bg-muted',
  },
};

export default function AdminHeader({
  tab,
  onTabChange,
  stats,
  statsFailed,
  wsConnected,
  pendingCount,
  onOpenPortal,
  onTogglePause,
  onLogout,
}: AdminHeaderProps) {
  const tabs: { id: AdminTab; label: string; badge: number }[] = [
    { id: 'dashboard', label: 'Dashboard', badge: 0 },
    { id: 'bypasses', label: 'Freigaben', badge: pendingCount },
    { id: 'logs', label: 'Live Query-Log', badge: 0 },
    { id: 'rules', label: 'Regeln', badge: 0 },
    { id: 'lists', label: 'Blocklisten', badge: 0 },
    { id: 'settings', label: 'Einstellungen', badge: 0 },
  ];

  // WAI-ARIA tabs pattern: arrow keys / Home / End move between tabs.
  const handleTabKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    const idx = tabs.findIndex((t) => t.id === tab);
    let next: number | null = null;
    if (e.key === 'ArrowRight') next = (idx + 1) % tabs.length;
    else if (e.key === 'ArrowLeft') next = (idx - 1 + tabs.length) % tabs.length;
    else if (e.key === 'Home') next = 0;
    else if (e.key === 'End') next = tabs.length - 1;
    if (next === null) return;
    e.preventDefault();
    const id = tabs[next].id;
    onTabChange(id);
    document.getElementById(`admin-tab-${id}`)?.focus();
  };

  // Never claim active protection without a current answer from the server.
  const protection =
    !stats || statsFailed ? 'unknown' : stats.blocking_paused ? 'paused' : 'active';
  const { label: protectionLabel, hint, action, dot } = PROTECTION[protection];

  return (
    <header className="border-b border-line bg-paper">
      <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-x-6 gap-y-3 px-4 pt-3 sm:px-6">
        <div className="flex min-w-0 flex-wrap items-baseline gap-x-3 gap-y-1">
          <h1 className="text-lg">
            <Wordmark />
          </h1>
          <span className="text-sm text-muted">Admin</span>
          <span className="flex min-w-0 items-center gap-1.5 text-sm text-muted">
            <span
              aria-hidden="true"
              className={`inline-block h-2 w-2 shrink-0 rounded-full ${
                wsConnected ? 'bg-ok' : 'bg-warn'
              }`}
            />
            <span role="status">{wsConnected ? 'Live verbunden' : 'Verbinde…'}</span>
            {stats?.upstreams?.[0] && (
              <>
                <span aria-hidden="true">·</span>
                <span className="truncate font-mono text-ink">{stats.upstreams[0]}</span>
              </>
            )}
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={onTogglePause}
            disabled={protection === 'unknown'}
            aria-label={`${protectionLabel} – ${hint}`}
            title={action}
            className={`${btnSecondarySm} ${protection === 'paused' ? 'border-warn/50' : ''}`}
          >
            <span
              aria-hidden="true"
              className={`inline-block h-2 w-2 rounded-full ${dot}`}
            />
            {protectionLabel}
          </button>

          <button type="button" onClick={onOpenPortal} className={btnSecondarySm}>
            Nutzer-Portal
          </button>

          <button type="button" onClick={onLogout} className={btnSecondarySm} title="Abmelden">
            <LogOut className="h-3.5 w-3.5" aria-hidden="true" />
            Abmelden
          </button>
        </div>
      </div>

      {/* Tabs */}
      <div
        role="tablist"
        aria-label="Admin-Bereiche"
        className="mx-auto mt-2 flex max-w-7xl gap-5 overflow-x-auto px-4 sm:px-6"
        onKeyDown={handleTabKeyDown}
      >
        {tabs.map(({ id, label, badge }) => {
          const selected = tab === id;
          return (
            <button
              key={id}
              id={`admin-tab-${id}`}
              type="button"
              role="tab"
              aria-selected={selected}
              aria-controls={ADMIN_TABPANEL_ID}
              tabIndex={selected ? 0 : -1}
              onClick={() => onTabChange(id)}
              className={`flex shrink-0 items-center gap-1.5 border-b-2 py-2.5 text-sm font-medium transition-colors ${
                selected
                  ? 'border-brand text-brand'
                  : 'border-transparent text-muted hover:text-ink'
              }`}
            >
              {label}
              {badge > 0 && (
                <span className="rounded border border-warn/50 px-1.5 font-mono text-xs tabular-nums text-warn">
                  {badge}
                  <span className="sr-only"> offen</span>
                </span>
              )}
            </button>
          );
        })}
      </div>
    </header>
  );
}
