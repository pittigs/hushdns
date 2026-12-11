import React from 'react';
import { Activity, Database as DbIcon, ShieldAlert, ShieldCheck, Zap } from 'lucide-react';
import type { DashboardStats } from '../../api';
import QueryPieChart from '../QueryPieChart';

export default function DashboardTab({ stats }: { stats: DashboardStats }) {
  return (
    <div className="space-y-6">
      {/* KPI Cards */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <KpiCard
          title="DNS-Anfragen gesamt"
          value={stats.total_queries.toLocaleString('de-DE')}
          sub={`${stats.blocked_rules_count.toLocaleString('de-DE')} geblockte Domains geladen`}
          icon={<Activity className="h-5 w-5 text-sky-400" />}
        />
        <KpiCard
          title="Blockiert"
          value={`${stats.blocked_queries.toLocaleString('de-DE')} (${stats.block_rate.toFixed(1)}%)`}
          sub={
            stats.bypassed_queries > 0
              ? `${stats.bypassed_queries.toLocaleString('de-DE')} via Client-Freigabe durchgelassen`
              : 'Werbung & Tracker gestoppt'
          }
          icon={<ShieldAlert className="h-5 w-5 text-rose-400" />}
        />
        <KpiCard
          title="Cache-Hits"
          value={stats.cached_queries.toLocaleString('de-DE')}
          sub={`${stats.cache_entries.toLocaleString('de-DE')} aktuell im RAM-Cache`}
          icon={<DbIcon className="h-5 w-5 text-emerald-400" />}
        />
        <KpiCard
          title="Ø Antwortzeit"
          value={`${stats.avg_latency_ms.toFixed(2)} ms`}
          sub={`${stats.active_bypasses_count} aktive Client-Freigabe(n)`}
          icon={<Zap className="h-5 w-5 text-amber-400" />}
        />
      </div>

      {/* 24h Activity Bar Chart & Query Distribution Donut Chart */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        <section className="rounded-2xl border border-slate-800 bg-slate-900/60 p-5 lg:col-span-8">
          <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-400">
              Aktivität (Letzte 24 Stunden, UTC)
            </h2>
            <div className="flex items-center gap-4 text-xs text-slate-400">
              <span className="flex items-center gap-1.5">
                <span className="h-2.5 w-2.5 rounded-sm bg-sky-500/80" /> Erlaubt
              </span>
              <span className="flex items-center gap-1.5">
                <span className="h-2.5 w-2.5 rounded-sm bg-rose-500/90" /> Blockiert
              </span>
            </div>
          </div>
          <TimelineChart timeline={stats.timeline} />
        </section>

        <QueryPieChart stats={stats} className="lg:col-span-4" />
      </div>

      {/* Top Lists (3 columns from md breakpoint) */}
      <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
        <TopListCard
          title="Top Blockierte Domains"
          items={stats.top_blocked.map((d) => ({ label: d.domain, count: d.count }))}
          accent="text-rose-400"
        />
        <TopListCard
          title="Top Erlaubte Domains"
          items={stats.top_allowed.map((d) => ({ label: d.domain, count: d.count }))}
          accent="text-emerald-400"
        />
        <TopListCard
          title="Top Clients"
          items={stats.top_clients.map((c) => ({ label: c.client_ip, count: c.count }))}
          accent="text-sky-400"
        />
      </div>

      {/* Active Upstreams Info */}
      <section className="rounded-2xl border border-slate-800 bg-slate-900/60 p-5">
        <h2 className="mb-3 text-sm font-semibold uppercase tracking-wider text-slate-400">
          Aktive Upstream-DNS-Server (Prioritätsreihenfolge)
        </h2>
        <div className="flex flex-wrap gap-2">
          {stats.upstreams.map((u, idx) => (
            <span
              key={u}
              className="inline-flex items-center gap-2 rounded-lg border border-slate-700 bg-slate-800/80 px-3 py-1.5 font-mono text-xs text-slate-200"
            >
              <ShieldCheck className="h-3.5 w-3.5 text-emerald-400" />
              <span className="text-slate-400">#{idx + 1}</span> {u}
            </span>
          ))}
        </div>
      </section>
    </div>
  );
}

function TimelineChart({ timeline }: { timeline: DashboardStats['timeline'] }) {
  const maxVal = Math.max(...timeline.map((b) => b.total), 1);
  return (
    <div className="relative">
      {/* Subtle Y-axis gridlines */}
      <div
        aria-hidden="true"
        className="pointer-events-none absolute inset-x-0 top-0 bottom-6 flex flex-col justify-between"
      >
        {[maxVal, Math.round(maxVal / 2), 0].map((tick, idx) => (
          <div
            key={idx}
            className="flex items-center gap-2 border-b border-dashed border-slate-800/80 pb-0.5 text-[10px] text-slate-400"
          >
            <span className="w-7 text-right font-mono">{tick}</span>
          </div>
        ))}
      </div>

      <div
        role="img"
        aria-label={`Anfragen pro Stunde: ${timeline.reduce((n, b) => n + b.total, 0)} gesamt, ${timeline.reduce((n, b) => n + b.blocked, 0)} blockiert`}
        className="ml-9 flex h-44 items-end gap-1.5 pt-2"
      >
        {timeline.map((bucket, idx) => {
          const totalH = bucket.total > 0 ? Math.max((bucket.total / maxVal) * 100, 6) : 2;
          const blockedPct = bucket.total > 0 ? (bucket.blocked / bucket.total) * 100 : 0;
          const label = bucket.hour.slice(11, 16);
          const showTick = idx % 3 === 0 || idx === timeline.length - 1;
          return (
            <div
              key={bucket.hour}
              className="group flex flex-1 flex-col items-center gap-1.5"
              title={`${bucket.hour}: ${bucket.total} gesamt, ${bucket.blocked} blockiert`}
            >
              <div className="flex h-36 w-full items-end justify-center">
                <div
                  className={`flex w-full max-w-[24px] flex-col justify-end overflow-hidden rounded-t transition-all ${
                    bucket.total > 0 ? 'bg-sky-500/80' : 'bg-slate-800/60'
                  }`}
                  style={{ height: `${totalH}%` }}
                >
                  {bucket.blocked > 0 && (
                    <div className="w-full bg-rose-500/90" style={{ height: `${blockedPct}%` }} />
                  )}
                </div>
              </div>
              <span className="h-4 text-[10px] font-mono text-slate-400">
                {showTick ? label : ''}
              </span>
            </div>
          );
        })}
      </div>
    </div>
  );
}

function KpiCard({
  title,
  value,
  sub,
  icon,
}: {
  title: string;
  value: string;
  sub: string;
  icon: React.ReactNode;
}) {
  return (
    <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-5">
      <div className="flex items-center justify-between">
        <span className="text-xs font-medium uppercase tracking-wider text-slate-400">{title}</span>
        {icon}
      </div>
      <div className="mt-2 text-2xl font-semibold tracking-tight text-slate-50">{value}</div>
      <div className="mt-1 text-xs text-slate-400">{sub}</div>
    </div>
  );
}

function TopListCard({
  title,
  items,
  accent,
}: {
  title: string;
  items: { label: string; count: number }[];
  accent: string;
}) {
  return (
    <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-5">
      <h3 className="mb-3 text-sm font-semibold uppercase tracking-wider text-slate-400">
        {title}
      </h3>
      {items.length === 0 ? (
        <p className="py-4 text-xs text-slate-400">Noch keine Daten</p>
      ) : (
        <ul className="space-y-2">
          {items.map((item) => (
            <li key={item.label} className="flex items-center justify-between gap-2 text-xs">
              <span className="truncate font-mono text-slate-200">{item.label}</span>
              <span className={`font-semibold ${accent}`}>
                {item.count.toLocaleString('de-DE')}
              </span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
