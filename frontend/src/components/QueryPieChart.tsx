import { useMemo, useState } from 'react';
import { DashboardStats } from '../api';
import { formatCount, formatPercent } from '../format';
import { panel } from './ui';

type SliceKey = 'blocked' | 'cached' | 'forwarded' | 'local' | 'bypassed' | 'error';

interface SliceConfig {
  key: SliceKey;
  label: string;
  /** Design token name (see index.css); used as rgb(var(--token)). */
  token: string;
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
const RADIUS = 66;
const CIRCUMFERENCE = 2 * Math.PI * RADIUS;
const STROKE_BASE = 14;
const STROKE_HOVER = 18;
/** Surface-coloured gap between neighbouring slices (in px along the ring). */
const SLICE_GAP = 2;

const tokenColor = (token: string) => `rgb(var(--${token}))`;

export default function QueryPieChart({ stats, className = '' }: QueryPieChartProps) {
  const [hoveredKey, setHoveredKey] = useState<SliceKey | null>(null);

  const { slices, sliceSum, totalQueries } = useMemo(() => {
    const base: SliceConfig[] = [
      { key: 'blocked', label: 'Blockiert', token: 'signal', value: stats.blocked_queries },
      { key: 'cached', label: 'Cache-Hit', token: 'brand', value: stats.cached_queries },
      { key: 'forwarded', label: 'Upstream', token: 'chart-1', value: stats.forwarded_queries },
      { key: 'local', label: 'Lokal-DNS', token: 'chart-2', value: stats.local_queries },
      { key: 'bypassed', label: 'Bypass', token: 'chart-3', value: stats.bypassed_queries },
      { key: 'error', label: 'Fehler', token: 'chart-4', value: stats.error_queries },
    ];
    const raw = base.map((s) => ({ ...s, value: Math.max(0, s.value ?? 0) }));

    const sum = raw.reduce((acc, item) => acc + item.value, 0);
    const visible = raw.filter((s) => s.value > 0).length;
    const gap = visible > 1 ? SLICE_GAP : 0;
    let cumulative = 0;

    const computed: ComputedSlice[] = raw.map((item) => {
      const ratio = sum > 0 ? item.value / sum : 0;
      const arc = ratio * CIRCUMFERENCE;
      const dashOffset = -cumulative;
      cumulative += arc;
      return {
        ...item,
        pct: ratio * 100,
        dashLength: Math.max(arc - gap, arc > 0 ? 0.5 : 0),
        dashOffset,
      };
    });

    const total = Math.max(0, stats.total_queries ?? sum);
    return { slices: computed, sliceSum: sum, totalQueries: total };
  }, [stats]);

  const hoveredSlice = hoveredKey ? (slices.find((s) => s.key === hoveredKey) ?? null) : null;
  const blockRate = Number.isFinite(stats.block_rate) ? stats.block_rate : 0;
  const summary =
    sliceSum > 0
      ? `Verteilung der DNS-Anfragen nach Status: ${slices
          .filter((s) => s.value > 0)
          .map((s) => `${s.label} ${formatCount(s.value)} (${formatPercent(s.pct)})`)
          .join(', ')}`
      : 'Verteilung der DNS-Anfragen nach Status: noch keine Daten';

  return (
    <section
      className={`${panel} flex h-full flex-col p-4 ${className}`}
      aria-labelledby="query-dist-heading"
    >
      <div className="mb-3 flex items-baseline justify-between gap-2">
        <h2 id="query-dist-heading" className="text-base font-semibold text-ink">
          Query-Verteilung
        </h2>
        <span className="font-mono text-sm tabular-nums text-muted">
          {formatCount(totalQueries)} gesamt
        </span>
      </div>

      <div className="flex flex-1 flex-col items-center justify-center gap-4 sm:flex-row lg:flex-col">
        {/* Donut */}
        <div className="relative h-40 w-40 shrink-0">
          <svg
            viewBox={`0 0 ${SVG_SIZE} ${SVG_SIZE}`}
            className="h-full w-full overflow-visible"
            role="img"
            aria-label={summary}
          >
            <g transform={`rotate(-90 ${CENTER} ${CENTER})`}>
              <circle
                cx={CENTER}
                cy={CENTER}
                r={RADIUS}
                fill="none"
                stroke="rgb(var(--line))"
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
                        stroke={tokenColor(slice.token)}
                        strokeLinecap="butt"
                        strokeDasharray={`${slice.dashLength} ${CIRCUMFERENCE}`}
                        strokeDashoffset={slice.dashOffset}
                        tabIndex={0}
                        aria-label={`${slice.label}: ${formatCount(slice.value)} (${formatPercent(slice.pct)})`}
                        className="cursor-pointer transition-[stroke-width,opacity] duration-150 focus:outline-none"
                        style={{
                          strokeWidth: isHovered ? STROKE_HOVER : STROKE_BASE,
                          opacity: isDimmed ? 0.35 : 1,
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

          {/* Center readout */}
          <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center px-6 text-center">
            {hoveredSlice ? (
              <>
                <span className="text-xs text-muted">{hoveredSlice.label}</span>
                <span className="mt-0.5 whitespace-nowrap font-mono text-xl font-medium tabular-nums text-ink">
                  {formatPercent(hoveredSlice.pct)}
                </span>
                <span className="font-mono text-xs tabular-nums text-muted">
                  {formatCount(hoveredSlice.value)}
                </span>
              </>
            ) : totalQueries === 0 && sliceSum === 0 ? (
              <>
                <span className="font-mono text-2xl font-medium text-muted">0</span>
                <span className="text-xs text-muted">Keine Daten</span>
              </>
            ) : (
              <>
                <span className="text-xs text-muted">Block-Quote</span>
                <span className="mt-0.5 whitespace-nowrap font-mono text-xl font-medium tabular-nums text-signal">
                  {formatPercent(blockRate)}
                </span>
                <span className="whitespace-nowrap font-mono text-xs tabular-nums text-muted">
                  {formatCount(totalQueries)} Anfragen
                </span>
              </>
            )}
          </div>
        </div>

        {/* Legend */}
        <div className="w-full divide-y divide-line/70">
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
                className={`flex w-full items-center justify-between gap-2 px-1 py-1 text-left text-sm transition-opacity ${
                  isHovered ? 'bg-paper' : ''
                } ${isDimmed ? 'opacity-50' : 'opacity-100'}`}
              >
                <span className="flex min-w-0 items-center gap-2">
                  <span
                    aria-hidden="true"
                    className="h-2.5 w-2.5 shrink-0 rounded-sm"
                    style={{ backgroundColor: tokenColor(slice.token) }}
                  />
                  <span className="truncate text-ink">{slice.label}</span>
                </span>
                <span className="flex shrink-0 items-baseline gap-3 font-mono tabular-nums">
                  <span className="text-ink">{formatCount(slice.value)}</span>
                  <span className="w-16 whitespace-nowrap text-right text-muted">
                    {formatPercent(slice.pct)}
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
