import { describe, expect, it } from 'vitest';
import { formatBytes, formatChartTime, formatClock, formatCpu, formatDateTime, formatDuration, formatMem, midnightsBetween, parseCpu, parseMem } from './format';

describe('formatBytes', () => {
  it.each([
    [0, '0 B'],
    [512, '512 B'],
    [1536, '1.5 KB'],
    [10 * 1024, '10 KB'],
    [5 * 1024 * 1024, '5.0 MB'],
    [3 * 1024 ** 3, '3.0 GB'],
    [-1, '—'],
    [Number.NaN, '—'],
  ])('%s → %s', (input, out) => {
    expect(formatBytes(input)).toBe(out);
  });
});

describe('formatDuration', () => {
  it.each([
    [0, '0s'],
    [59_000, '59s'],
    [83_000, '1m 23s'],
    [3_725_000, '1h 2m'],
    [-5, '—'],
  ])('%s ms → %s', (input, out) => {
    expect(formatDuration(input)).toBe(out);
  });
});

describe('Kubernetes quantities', () => {
  it.each([
    ['500m', 500],
    ['1', 1000],
    ['0.25', 250],
    ['2500000n', 2.5],
    ['', NaN],
  ])('cpu %s → %s', (q, out) => expect(parseCpu(q)).toBe(out));

  it.each([
    ['512Mi', 512 * 2 ** 20],
    ['1Gi', 2 ** 30],
    ['1G', 1e9],
    ['128974848', 128974848],
    ['1e3', 1000],
    ['abc', NaN],
  ])('memory %s → %s', (q, out) => expect(parseMem(q)).toBe(out));

  it.each([
    [120, '120m'],
    [1500, '1.5'],
    [12_000, '12'],
    [-1, '—'],
  ])('formatCpu %s → %s', (m, out) => expect(formatCpu(m)).toBe(out));

  it.each([
    [432013312, '412Mi'],
    [1.5 * 2 ** 30, '1.5Gi'],
    [512, '512B'],
    [NaN, '—'],
  ])('formatMem %s → %s', (b, out) => expect(formatMem(b)).toBe(out));
});

describe('formatDateTime / formatClock', () => {
  // One format whatever the language or the browser's region (2.23.2): ISO 8601, local time, 24 h.
  const d = new Date(2026, 10, 6, 9, 5, 7); // 6 Nov 2026 09:05:07 local
  it('writes year-month-day and a 24 h clock', () => {
    expect(formatDateTime(d)).toBe('2026-11-06 09:05:07');
    expect(formatDateTime(d.toISOString())).toBe('2026-11-06 09:05:07');
    expect(formatDateTime(d.getTime(), false)).toBe('2026-11-06 09:05');
    expect(formatClock(new Date(2026, 10, 6, 23, 37, 51))).toBe('23:37');
    expect(formatClock(d, true)).toBe('09:05:07');
  });
  it('dashes what is not a date', () => {
    expect(formatDateTime('nope')).toBe('—');
    expect(formatClock('')).toBe('—');
  });
});

describe('chart times', () => {
  // Local times, so the test holds in any time zone.
  const now = new Date(2026, 11, 7, 10, 30).getTime();
  const at = (d: number, h: number, m = 0) => new Date(2026, 11, d, h, m).getTime();

  it('shows the date only for a time that is not today', () => {
    expect(formatChartTime(at(7, 9, 5), now)).toBe('09:05');
    expect(formatChartTime(at(7, 0, 0), now)).toBe('00:00');
    expect(formatChartTime(at(6, 23, 59), now)).toBe('2026-12-06 23:59');
  });

  it('finds the midnights a range crosses', () => {
    expect(midnightsBetween(at(6, 10, 30), now)).toEqual([at(7, 0)]); // 24h
    expect(midnightsBetween(at(7, 4, 30), now)).toEqual([]); // 6h, same day
    expect(midnightsBetween(at(7, 0), now)).toEqual([]); // starting at midnight: no line on the edge
    expect(midnightsBetween(new Date(2026, 10, 30, 10, 30).getTime(), now)).toHaveLength(7); // 7d
  });
});
