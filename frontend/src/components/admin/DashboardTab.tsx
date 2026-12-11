import React from 'react';
import type { DashboardStats } from '../../api';
import { formatCount, formatMs, formatPercent } from '../../format';
import QueryPieChart from '../QueryPieChart';
import { panel } from '../ui';

export default function DashboardTab({ stats }: { stats: DashboardStats }) {
  return (
    <div className="space-y-5">
      {/* KPI row: one box, cells separated by hairlines */}
      <dl className="grid grid-cols-1 gap-px overflow-hidden rounded-md border border-line bg-line sm:grid-cols-2 lg:grid-cols-4">
        <Kpi
          title="DNS-Anfragen gesamt"
          value={formatCount(stats.total_queries)}
          sub={`${formatCount(stats.blocked_rules_count)} geblockte Domains geladen`}
        />
        <Kpi
          title="Blockiert"
          value={formatCount(stats.blocked_queries)}
          valueClass="text-signal"
          extra={formatPercent(stats.block_rate)}
          sub={
            stats.bypassed_queries > 0
              ? `${formatCount(stats.bypassed_queries)} via Client-Freigabe durchgelassen`
              : 'Werbung & Tracker gestoppt'
          }
        />
        <Kpi
          title="Cache-Hits"
          value={formatCount(stats.cached_queries)}
          sub={`${formatCount(stats.cache_entries)} aktuell im RAM-Cache`}
        />
        <Kpi
          title="Ø Antwortzeit"
          value={formatMs(stats.avg_latency_ms)}
          sub={`${formatCount(stats.active_bypasses_count)} aktive Client-Freigabe(n)`}
        />
      </dl>

      {/* 24h activity & query distribution */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
        <section className={`${panel} flex flex-col p-4 lg:col-span-8`} aria-labelledby="timeline-heading">
          <div className="mb-3 flex flex-wrap items-baseline justify-between gap-2">
            <h2 id="timeline-heading" className="text-base font-semibold text-ink">
              Aktivität (Letzte 24 Stunden, UTC)
            </h2>
            <div className="flex items-center gap-4 text-sm text-muted">
              <span className="flex items-center gap-1.5">
                <span aria-hidden="true" className="h-2.5 w-2.5 rounded-sm bg-chart-1" /> Erlaubt
              </span>
              <span className="flex items-center gap-1.5">
                <span aria-hidden="true" className="h-2.5 w-2.5 rounded-sm bg-signal" /> Blockiert
              </span>
            </div>
          </div>
          <TimelineChart timeline={stats.timeline} />
        </section>

        <QueryPieChart stats={stats} className="lg:col-span-4" />
      </div>

      {/* Top lists: one box, three columns */}
      <div
        className={`${panel} grid grid-cols-1 divide-y divide-line md:grid-cols-3 md:divide-x md:divide-y-0`}
      >
        <TopList
          title="Top Blockierte Domains"
          items={stats.top_blocked.map((d) => ({ label: d.domain, count: d.count }))}
          countClass="text-signal"
        />
        <TopList
          title="Top Erlaubte Domains"
          items={stats.top_allowed.map((d) => ({ label: d.domain, count: d.count }))}
        />
        <TopList
          title="Top Clients"
          items={stats.top_clients.map((c) => ({ label: c.client_ip, count: c.count }))}
        />
      </div>

      {/* Active upstreams */}
      <section className={`${panel} p-4`} aria-labelledby="upstreams-heading">
        <h2 id="upstreams-heading" className="mb-2 text-base font-semibold text-ink">
          Aktive Upstream-DNS-Server (Prioritätsreihenfolge)
        </h2>
        <ol className="space-y-1">
          {stats.upstreams.map((u, idx) => (
            <li key={u} className="flex items-baseline gap-3 font-mono text-sm">
              <span className="w-6 shrink-0 text-right tabular-nums text-muted">{idx + 1}.</span>
              <span className="break-all text-ink">{u}</span>
            </li>
          ))}
        </ol>
      </section>
    </div>
  );
}

function TimelineChart({ timeline }: { timeline: DashboardStats['timeline'] }) {
  const maxVal = Math.max(...timeline.map((b) => b.total), 1);
  const total = timeline.reduce((n, b) => n + b.total, 0);
  const blocked = timeline.reduce((n, b) => n + b.blocked, 0);
  return (
    <div className="relative flex min-h-[12rem] flex-1 flex-col">
      {/* Recessive y-axis gridlines */}
      <div
        aria-hidden="true"
        className="pointer-events-none absolute inset-x-0 top-0 bottom-6 flex flex-col justify-between"
      >
        {[maxVal, Math.round(maxVal / 2), 0].map((tick, idx) => (
          <div
            key={idx}
            className="flex items-center gap-2 border-b border-line/70 pb-0.5 text-xs text-muted"
          >
            <span className="w-10 text-right font-mono tabular-nums">{formatCount(tick)}</span>
          </div>
        ))}
      </div>

      <div
        role="img"
        aria-label={`Anfragen pro Stunde: ${formatCount(total)} gesamt, ${formatCount(blocked)} blockiert`}
        className="relative ml-12 flex flex-1 items-stretch gap-[3px] pt-2"
      >
        {timeline.map((bucket, idx) => {
          const totalH = bucket.total > 0 ? Math.max((bucket.total / maxVal) * 100, 4) : 1;
          const blockedPct = bucket.total > 0 ? (bucket.blocked / bucket.total) * 100 : 0;
          const allowedPct = 100 - blockedPct;
          const label = bucket.hour.slice(11, 16);
          const showTick = idx % 3 === 0 || idx === timeline.length - 1;
          return (
            <div
              key={bucket.hour}
              className="flex flex-1 flex-col items-center gap-1.5"
              title={`${label} UTC: ${formatCount(bucket.total)} gesamt, ${formatCount(bucket.blocked)} blockiert`}
            >
              <div className="flex w-full flex-1 items-end justify-center">
                {bucket.total > 0 ? (
                  <div
                    className="flex w-full max-w-[18px] flex-col justify-end gap-[2px]"
                    style={{ height: `${totalH}%` }}
                  >
                    {allowedPct > 0 && (
                      <div
                        className="w-full rounded-t-sm bg-chart-1"
                        style={{ flexGrow: allowedPct, flexBasis: 0, minHeight: 1 }}
                      />
                    )}
                    {bucket.blocked > 0 && (
                      <div
                        className={`w-full bg-signal ${allowedPct > 0 ? '' : 'rounded-t-sm'}`}
                        style={{ flexGrow: blockedPct, flexBasis: 0, minHeight: 1 }}
                      />
                    )}
                  </div>
                ) : (
                  <div className="h-px w-full max-w-[18px] bg-line" />
                )}
              </div>
              <span className="h-4 font-mono text-xs tabular-nums text-muted">
                {showTick ? label : ''}
              </span>
            </div>
          );
        })}
      </div>
    </div>
  );
}

function Kpi({
  title,
  value,
  sub,
  extra,
  valueClass = 'text-ink',
}: {
  title: string;
  value: string;
  sub: string;
  extra?: string;
  valueClass?: string;
}) {
  return (
    <div className="bg-surface px-4 py-3">
      <dt className="text-sm text-muted">{title}</dt>
      <dd className="mt-1 flex flex-wrap items-baseline gap-x-2">
        <span
          className={`whitespace-nowrap font-mono text-2xl font-medium tabular-nums ${valueClass}`}
        >
          {value}
        </span>
        {extra && (
          <span className="whitespace-nowrap font-mono text-sm tabular-nums text-muted">
            {extra}
          </span>
        )}
      </dd>
      <dd className="mt-0.5 text-sm text-muted">{sub}</dd>
    </div>
  );
}

function TopList({
  title,
  items,
  countClass = 'text-ink',
}: {
  title: string;
  items: { label: string; count: number }[];
  countClass?: string;
}) {
  return (
    <section className="min-w-0 p-4">
      <h3 className="mb-2 text-sm font-semibold text-ink">{title}</h3>
      {items.length === 0 ? (
        <p className="py-2 text-sm text-muted">Noch keine Daten</p>
      ) : (
        <ul className="space-y-1.5">
          {items.map((item) => (
            <li key={item.label} className="flex items-baseline justify-between gap-3 text-sm">
              <span className="truncate font-mono text-ink">{item.label}</span>
              <span className={`shrink-0 font-mono tabular-nums ${countClass}`}>
                {formatCount(item.count)}
              </span>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
