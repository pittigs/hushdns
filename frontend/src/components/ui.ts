/**
 * Shared Tailwind class strings for the "Papier & Tinte" look.
 * Kept as plain strings so components stay readable and consistent.
 */

/** Bordered panel on paper. */
export const panel = 'rounded-md border border-line bg-surface';

/** Panel header row (title + optional actions), separated by a hairline. */
export const panelHeader = 'flex flex-wrap items-start justify-between gap-3 border-b border-line px-4 py-3';

export const h2 = 'text-base font-semibold text-ink';
export const lead = 'mt-0.5 text-sm text-muted';

/** Form label above an input. */
export const label = 'mb-1 block text-sm text-muted';

const btnBase =
  'inline-flex items-center justify-center gap-1.5 rounded-md font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-50';

export const btnPrimary = `${btnBase} border border-transparent bg-brand px-3.5 py-2 text-sm text-brand-contrast hover:bg-brand/90`;
export const btnSecondary = `${btnBase} border border-line bg-surface px-3.5 py-2 text-sm text-ink hover:bg-paper`;
export const btnDanger = `${btnBase} border border-danger/40 bg-surface px-3.5 py-2 text-sm text-danger hover:bg-danger/5`;
/** Small variants for table rows / inline actions. */
export const btnPrimarySm = `${btnBase} border border-transparent bg-brand px-2.5 py-1 text-sm text-brand-contrast hover:bg-brand/90`;
export const btnSecondarySm = `${btnBase} border border-line bg-surface px-2.5 py-1 text-sm text-ink hover:bg-paper`;
export const btnDangerSm = `${btnBase} border border-danger/40 bg-surface px-2.5 py-1 text-sm text-danger hover:bg-danger/5`;
/** Square icon-only button (needs aria-label). */
export const btnIcon = `${btnBase} h-8 w-8 border border-line bg-surface text-muted hover:text-ink`;
export const btnIconDanger = `${btnBase} h-8 w-8 text-muted hover:bg-danger/5 hover:text-danger`;

/** Toggle chip (aria-pressed): selected = brand outline + brand text. */
export function chip(selected: boolean): string {
  return `${btnBase} border px-3 py-1.5 text-sm ${
    selected
      ? 'border-brand bg-brand/10 text-brand'
      : 'border-line bg-surface text-ink hover:bg-paper'
  }`;
}

export const input =
  'rounded-md border border-line bg-surface px-3 py-2 text-sm text-ink placeholder:text-muted focus:border-brand focus:outline-none focus:ring-1 focus:ring-brand';

/** Subtle badge. Pass a text colour class (e.g. `text-signal`) as tone. */
export function badge(tone = 'text-muted'): string {
  return `inline-flex items-center gap-1 rounded border border-line px-1.5 py-px text-xs font-medium ${tone}`;
}

/** Table conventions. */
export const table = 'w-full text-left text-sm';
export const thead = 'border-b border-line text-sm text-muted';
export const th = 'px-4 py-2.5 font-medium';
export const tbody = 'divide-y divide-line';
export const td = 'px-4 py-2.5';

/** Inline message boxes. */
export const errorBox =
  'flex items-start gap-2 rounded-md border border-danger/40 bg-danger/5 px-3 py-2 text-sm text-danger';
export const warnBox =
  'rounded-md border border-warn/40 bg-warn/5 px-3 py-2 text-sm text-ink';
export const okBox =
  'flex items-start gap-2 rounded-md border border-ok/40 bg-ok/5 px-3 py-2 text-sm text-ok';
