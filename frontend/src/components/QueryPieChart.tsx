import { useMemo, useState } from 'react';
import { DashboardStats } from '../api';

type SliceKey = 'blocked' | 'cached' | 'forwarded' | 'local' | 'bypassed' | 'error';

interface SliceConfig {
  key: SliceKey;
  label: string;
  color: string;
  textClass: string;
  value: number;
}

interface ComputedSlice extends SliceConfig {
  pct: number;
  dashLength: number;
  dashOffset: number;
}

interface QueryPieChartProps {
  stats: DashboardStats;
  className?: string;
}

const SVG_SIZE = 180;
const CENTER = SVG_SIZE / 2;
const RADIUS = 64;
const CIRCUMFERENCE = 2 * Math.PI * RADIUS;
const STROKE_BASE = 20;
const STROKE_HOVER = 24;

export default function QueryPieChart({ stats, className = '' }: QueryPieChartProps) {
  const [hoveredKey, setHoveredKey] = useState<SliceKey | null>(null);

  const { slices, sliceSum, totalQueries } = useMemo(() => {
    const raw: SliceConfig[] = [
      {
        key: 'blocked',
        label: 'Blockiert',
        color: '#f43f5e',
        textClass: 'text-rose-400',
        value: Math.max(0, stats.blocked_queries ?? 0),
      },
      {
        key: 'cached',
        label: 'Cache-Hit',
        color: '#10b981',
        textClass: 'text-emerald-400',
        value: Math.max(0, stats.cached_queries ?? 0),
      },
      {
        key: 'forwarded',
        label: 'Upstream',
        color: '#0ea5e9',
        textClass: 'text-sky-400',
        value: Math.max(0, stats.forwarded_queries ?? 0),
      },
      {
        key: 'local',
        label: 'Lokal-DNS',
        color: '#818cf8',
        textClass: 'text-indigo-400',
        value: Math.max(0, stats.local_queries ?? 0),
      },
      {
        key: 'bypassed',
        label: 'Bypass',
        color: '#f59e0b',
        textClass: 'text-amber-400',
        value: Math.max(0, stats.bypassed_queries ?? 0),
      },
      {
        key: 'error',
        label: 'Fehler',
        color: '#64748b',
        textClass: 'text-slate-400',
        value: Math.max(0, stats.error_queries ?? 0),
      },
    ];

    const sum = raw.reduce((acc, item) => acc + item.value, 0);
    let cumulative = 0;

    const computed: ComputedSlice[] = raw.map((item) => {
      const ratio = sum > 0 ? item.value / sum : 0;
      const dashLength = ratio * CIRCUMFERENCE;
      const dashOffset = -cumulative;
      cumulative += dashLength;
      return {
        ...item,
        pct: ratio * 100,
        dashLength,
        dashOffset,
      };
    });

    const total = Math.max(0, stats.total_queries ?? sum);
    return { slices: computed, sliceSum: sum, totalQueries: total };
  }, [stats]);

  const hoveredSlice = hoveredKey ? slices.find((s) => s.key === hoveredKey) ?? null : null;
  const blockRate = Number.isFinite(stats.block_rate) ? stats.block_rate : 0;

  return (
    <section
      className={`flex h-full flex-col rounded-2xl border border-slate-800 bg-slate-900/60 p-5 ${className}`}
    >
      <div className="mb-3 flex items-center justify-between gap-2">
        <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-400">
          Query-Verteilung
        </h2>
        <span className="font-mono text-xs text-slate-500">
          {totalQueries.toLocaleString('de-DE')} gesamt
        </span>
      </div>

      <div className="flex flex-1 flex-col items-center justify-center gap-4 sm:flex-row lg:flex-col">
        {/* Donut SVG */}
        <div className="relative h-40 w-40 shrink-0">
          <svg
            viewBox={`0 0 ${SVG_SIZE} ${SVG_SIZE}`}
            className="h-full w-full overflow-visible"
            role="img"
            aria-label="Verteilung der DNS-Anfragen nach Status"
          >
            <g transform={`rotate(-90 ${CENTER} ${CENTER})`}>
              {/* Subtle track ring */}
              <circle
                cx={CENTER}
                cy={CENTER}
                r={RADIUS}
                fill="none"
                stroke="#1e293b"
                strokeWidth={STROKE_BASE}
              />

              {sliceSum > 0 &&
                slices
                  .filter((slice) => slice.value > 0)
                  .map((slice) => {
                    const isHovered = hoveredKey === slice.key;
                    const isDimmed = hoveredKey !== null && !isHovered;
                    return (
                      <circle
                        key={slice.key}
                        cx={CENTER}
                        cy={CENTER}
                        r={RADIUS}
                        fill="none"
                        stroke={slice.color}
                        strokeLinecap="butt"
                        strokeDasharray={`${slice.dashLength} ${CIRCUMFERENCE}`}
                        strokeDashoffset={slice.dashOffset}
                        tabIndex={0}
                        aria-label={`${slice.label}: ${slice.value.toLocaleString('de-DE')} (${slice.pct.toFixed(1)}%)`}
                        className="cursor-pointer transition-all duration-200 focus:outline-none"
                        style={{
                          strokeWidth: isHovered ? STROKE_HOVER : STROKE_BASE,
                          opacity: isDimmed ? 0.35 : 0.95,
                          filter: isHovered ? `drop-shadow(0 0 6px ${slice.color}66)` : undefined,
                        }}
                        onMouseEnter={() => setHoveredKey(slice.key)}
                        onMouseLeave={() => setHoveredKey(null)}
                        onFocus={() => setHoveredKey(slice.key)}
                        onBlur={() => setHoveredKey(null)}
                      />
                    );
                  })}
            </g>
          </svg>

          {/* Center Readout */}
          <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center px-6 text-center">
            {hoveredSlice ? (
              <>
                <span className={`text-[11px] font-medium ${hoveredSlice.textClass}`}>
                  {hoveredSlice.label}
                </span>
                <span className="mt-0.5 font-mono text-xl font-semibold tracking-tight text-slate-50 tabular-nums">
                  {hoveredSlice.pct.toFixed(1)}%
                </span>
                <span className="font-mono text-[11px] text-slate-400 tabular-nums">
                  {hoveredSlice.value.toLocaleString('de-DE')}
                </span>
              </>
            ) : totalQueries === 0 && sliceSum === 0 ? (
              <>
                <span className="font-mono text-2xl font-semibold tracking-tight text-slate-300">
                  0
                </span>
                <span className="text-[11px] text-slate-500">Keine Daten</span>
              </>
            ) : (
              <>
                <span className="text-[11px] font-medium text-slate-400">Block-Quote</span>
                <span className="mt-0.5 font-mono text-xl font-semibold tracking-tight text-slate-50 tabular-nums">
                  {blockRate.toFixed(1)}%
                </span>
                <span className="font-mono text-[11px] text-slate-400 tabular-nums">
                  {totalQueries.toLocaleString('de-DE')} Anfragen
                </span>
              </>
            )}
          </div>
        </div>

        {/* Compact Interactive Legend */}
        <div className="w-full space-y-1">
          {slices.map((slice) => {
            const isHovered = hoveredKey === slice.key;
            const isDimmed = hoveredKey !== null && !isHovered;
            return (
              <button
                key={slice.key}
                type="button"
                onMouseEnter={() => setHoveredKey(slice.key)}
                onMouseLeave={() => setHoveredKey(null)}
                onFocus={() => setHoveredKey(slice.key)}
                onBlur={() => setHoveredKey(null)}
                className={`flex w-full items-center justify-between gap-2 rounded-lg px-2 py-1 text-left text-xs transition ${
                  isHovered
                    ? 'bg-slate-800/80 ring-1 ring-slate-700'
                    : 'hover:bg-slate-800/40'
                } ${isDimmed ? 'opacity-50' : 'opacity-100'}`}
              >
                <span className="flex min-w-0 items-center gap-2">
                  <span
                    className="h-2.5 w-2.5 shrink-0 rounded-full"
                    style={{ backgroundColor: slice.color }}
                  />
                  <span className="truncate text-slate-200">{slice.label}</span>
                </span>
                <span className="flex shrink-0 items-center gap-2 font-mono tabular-nums">
                  <span className="text-slate-300">
                    {slice.value.toLocaleString('de-DE')}
                  </span>
                  <span className="w-11 text-right text-slate-500">
                    {slice.pct.toFixed(1)}%
                  </span>
                </span>
              </button>
            );
          })}
        </div>
      </div>
    </section>
  );
}
