/**
 * German number formatting for the UI ("1.234", "49,2 %", "0,57 ms").
 * A narrow no-break space (U+202F) separates value and unit so they never wrap apart.
 */
export const NNBSP = ' ';

const intFormat = new Intl.NumberFormat('de-DE', { maximumFractionDigits: 0 });
const decimalFormats = new Map<number, Intl.NumberFormat>();

function decimalFormat(digits: number): Intl.NumberFormat {
  let f = decimalFormats.get(digits);
  if (!f) {
    f = new Intl.NumberFormat('de-DE', {
      minimumFractionDigits: digits,
      maximumFractionDigits: digits,
    });
    decimalFormats.set(digits, f);
  }
  return f;
}

const safe = (n: number) => (Number.isFinite(n) ? n : 0);

/** Integer with German thousands separator: 1234 → "1.234". */
export function formatCount(n: number): string {
  return intFormat.format(safe(n));
}

/** Fixed decimals with German comma: (0.567, 2) → "0,57". */
export function formatDecimal(n: number, digits: number): string {
  return decimalFormat(digits).format(safe(n));
}

/** Percentage value (already 0–100): 49.2 → "49,2 %". */
export function formatPercent(pct: number, digits = 1): string {
  return `${formatDecimal(pct, digits)}${NNBSP}%`;
}

/** Milliseconds: 0.567 → "0,57 ms". */
export function formatMs(ms: number, digits = 2): string {
  return `${formatDecimal(ms, digits)}${NNBSP}ms`;
}
