import React from 'react';
import {
  Activity,
  Globe,
  ListFilter,
  LogOut,
  Pause,
  Play,
  Search,
  Settings,
  Shield,
  UserCheck,
  Users,
} from 'lucide-react';
import type { DashboardStats } from '../../api';

export type AdminTab = 'dashboard' | 'bypasses' | 'logs' | 'rules' | 'lists' | 'settings';

interface AdminHeaderProps {
  tab: AdminTab;
  onTabChange: (tab: AdminTab) => void;
  stats: DashboardStats | null;
  wsConnected: boolean;
  pendingCount: number;
  onOpenPortal: () => void;
  onTogglePause: () => void;
  onLogout: () => void;
}

export default function AdminHeader({
  tab,
  onTabChange,
  stats,
  wsConnected,
  pendingCount,
  onOpenPortal,
  onTogglePause,
  onLogout,
}: AdminHeaderProps) {
  return (
    <header className="sticky top-0 z-20 border-b border-slate-800/80 bg-slate-950/90 backdrop-blur">
      <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-4 px-4 py-3 sm:px-6">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-emerald-500/15 text-emerald-400 ring-1 ring-emerald-500/30">
            <Shield className="h-6 w-6" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h1 className="text-lg font-semibold tracking-tight">DNS Blocker</h1>
              <span className="rounded-full bg-emerald-500/15 px-2 py-0.5 text-xs font-medium text-emerald-300 ring-1 ring-emerald-500/30">
                Admin-Panel
              </span>
            </div>
            <div className="flex items-center gap-2 text-xs text-slate-400">
              <span
                className={`inline-block h-2 w-2 rounded-full ${
                  wsConnected ? 'bg-emerald-400' : 'bg-amber-400'
                }`}
              />
              <span>{wsConnected ? 'Live verbunden' : 'Verbinde…'}</span>
              {stats?.upstreams?.[0] && (
                <>
                  <span>•</span>
                  <span className="font-mono text-slate-300">{stats.upstreams[0]}</span>
                </>
              )}
            </div>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <button
            onClick={onOpenPortal}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-200 transition hover:bg-slate-800"
          >
            <Users className="h-3.5 w-3.5 text-sky-400" />
            Nutzer-Portal
          </button>

          <button
            onClick={onTogglePause}
            className={`inline-flex items-center gap-2 rounded-lg px-3.5 py-2 text-xs font-medium transition ${
              stats?.blocking_paused
                ? 'bg-amber-500/20 text-amber-300 ring-1 ring-amber-500/40 hover:bg-amber-500/30'
                : 'bg-emerald-500/15 text-emerald-300 ring-1 ring-emerald-500/30 hover:bg-emerald-500/25'
            }`}
          >
            {stats?.blocking_paused ? (
              <>
                <Play className="h-3.5 w-3.5" />
                Blocking pausiert
              </>
            ) : (
              <>
                <Pause className="h-3.5 w-3.5" />
                Schutz aktiv
              </>
            )}
          </button>

          <button
            onClick={onLogout}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-800 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-400 transition hover:border-rose-500/40 hover:text-rose-300"
            title="Abmelden"
          >
            <LogOut className="h-3.5 w-3.5" />
            Abmelden
          </button>
        </div>
      </div>

      {/* Tabs */}
      <div className="mx-auto flex max-w-7xl gap-1 overflow-x-auto px-4 sm:px-6">
        {(
          [
            { id: 'dashboard', label: 'Dashboard', icon: Activity },
            { id: 'bypasses', label: 'Freigaben', icon: UserCheck, badge: pendingCount },
            { id: 'logs', label: 'Live Query-Log', icon: Search },
            { id: 'rules', label: 'Regeln', icon: ListFilter },
            { id: 'lists', label: 'Blocklisten', icon: Globe },
            { id: 'settings', label: 'Einstellungen', icon: Settings },
          ] as const
        ).map(({ id, label, icon: Icon, ...rest }) => {
          const badge = 'badge' in rest ? rest.badge : 0;
          return (
            <button
              key={id}
              onClick={() => onTabChange(id)}
              className={`flex shrink-0 items-center gap-2 border-b-2 px-4 py-2.5 text-sm font-medium transition ${
                tab === id
                  ? 'border-emerald-400 text-emerald-300'
                  : 'border-transparent text-slate-400 hover:text-slate-200'
              }`}
            >
              <Icon className="h-4 w-4" />
              {label}
              {badge > 0 && (
                <span className="rounded-full bg-amber-500/20 px-2 py-0.5 text-[11px] font-semibold text-amber-300 ring-1 ring-amber-500/40">
                  {badge}
                </span>
              )}
            </button>
          );
        })}
      </div>
    </header>
  );
}
