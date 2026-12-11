import { describe, expect, it } from 'vitest';
import { parseCast } from './cast';

describe('parseCast', () => {
  it('reads the size, output and resizes; skips input, markers and a cut line', () => {
    const cast = [
      JSON.stringify({ version: 2, width: 120, height: 30 }),
      JSON.stringify([0.1, 'o', '$ ls\r\n']),
      JSON.stringify([0.2, 'i', 'ls\r']),
      JSON.stringify([0.3, 'r', '100x40']),
      JSON.stringify([0.4, 'm', 'mark']),
      JSON.stringify([0.5, 'o', 'a.txt\r\n']),
      '[0.6, "o", "cut',
      '',
    ].join('\n');
    expect(parseCast(cast)).toEqual({
      cols: 120,
      rows: 30,
      events: [
        { type: 'o', data: '$ ls\r\n' },
        { type: 'r', cols: 100, rows: 40 },
        { type: 'o', data: 'a.txt\r\n' },
      ],
    });
  });

  it('falls back to 80×24 without a usable header', () => {
    expect(parseCast('not json\n[0, "o", "x"]')).toEqual({ cols: 80, rows: 24, events: [{ type: 'o', data: 'x' }] });
  });
});
