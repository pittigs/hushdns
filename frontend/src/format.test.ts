import { describe, expect, it } from 'vitest';
import { formatCount, formatDecimal, formatMs, formatPercent, NNBSP } from './format';

describe('German number formatting', () => {
  it('uses a dot as thousands separator', () => {
    expect(formatCount(1234)).toBe('1.234');
    expect(formatCount(1234567)).toBe('1.234.567');
    expect(formatCount(12)).toBe('12');
  });

  it('uses a comma as decimal separator', () => {
    expect(formatDecimal(0.567, 2)).toBe('0,57');
    expect(formatPercent(49.23)).toBe(`49,2${NNBSP}%`);
    expect(formatMs(0.567)).toBe(`0,57${NNBSP}ms`);
    expect(formatMs(12.34, 1)).toBe(`12,3${NNBSP}ms`);
  });

  it('treats non-finite values as zero', () => {
    expect(formatPercent(Number.NaN)).toBe(`0,0${NNBSP}%`);
    expect(formatCount(Number.POSITIVE_INFINITY)).toBe('0');
  });
});
