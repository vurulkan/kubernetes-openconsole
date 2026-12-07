// Small display formatters shared by admin tables.

const UNITS = ['B', 'KB', 'MB', 'GB', 'TB'];

/** 1536 → "1.5 KB". Negative / non-finite input renders as a dash. */
export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return '—';
  let value = bytes;
  let unit = 0;
  while (value >= 1024 && unit < UNITS.length - 1) {
    value /= 1024;
    unit++;
  }
  return `${value >= 10 || unit === 0 ? Math.round(value) : value.toFixed(1)} ${UNITS[unit]}`;
}

const p2 = (n: number) => String(n).padStart(2, '0');

/**
 * Every date and time in the UI, whatever the language or the browser's region:
 * ISO 8601 in local time, 24 h ("2026-11-16 23:37:51"), like the audit log.
 * Unparseable input renders as a dash.
 */
export function formatDateTime(value: string | number | Date, seconds = true): string {
  const d = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(d.getTime())) return '—';
  return `${formatDate(d.getTime())} ${formatClock(d, seconds)}`;
}

/** The time of day only, 24 h: "23:37" (or "23:37:51"). */
export function formatClock(value: string | number | Date, seconds = false): string {
  const d = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(d.getTime())) return '—';
  return `${p2(d.getHours())}:${p2(d.getMinutes())}${seconds ? `:${p2(d.getSeconds())}` : ''}`;
}

/** The local day only: "2026-12-06". */
export function formatDate(value: number): string {
  const d = new Date(value);
  return `${d.getFullYear()}-${p2(d.getMonth() + 1)}-${p2(d.getDate())}`;
}

/** A chart's time: "14:05" today, "2026-12-06 14:05" on any other day (24 h ago reads as yesterday). */
export function formatChartTime(value: number, now = Date.now()): string {
  return formatDate(value) === formatDate(now) ? formatClock(value) : formatDateTime(value, false);
}

/** Local midnights strictly between `from` and `to` (ms): where a chart crosses into a new day. */
export function midnightsBetween(from: number, to: number): number[] {
  const out: number[] = [];
  const d = new Date(from);
  d.setHours(24, 0, 0, 0); // the next midnight
  for (; d.getTime() < to; d.setDate(d.getDate() + 1)) out.push(d.getTime());
  return out;
}

/** 83_000 → "1m 23s"; 3_725_000 → "1h 2m". */
export function formatDuration(ms: number): string {
  if (!Number.isFinite(ms) || ms < 0) return '—';
  const total = Math.round(ms / 1000);
  const h = Math.floor(total / 3600);
  const m = Math.floor((total % 3600) / 60);
  const s = total % 60;
  if (h > 0) return `${h}h ${m}m`;
  if (m > 0) return `${m}m ${s}s`;
  return `${s}s`;
}

// Kubernetes quantities. CPU in millicores, memory in bytes; unparseable → NaN.
const MEM_SUFFIX: Record<string, number> = {
  Ki: 2 ** 10, Mi: 2 ** 20, Gi: 2 ** 30, Ti: 2 ** 40,
  k: 1e3, K: 1e3, M: 1e6, G: 1e9, T: 1e12, m: 1e-3,
};

/** "500m" → 500, "1" → 1000, "0.25" → 250. */
export function parseCpu(q?: string): number {
  if (!q) return NaN;
  if (q.endsWith('m')) return Number(q.slice(0, -1));
  if (q.endsWith('n')) return Number(q.slice(0, -1)) / 1e6;
  return Number(q) * 1000;
}

/** "512Mi" → 536870912, "1G" → 1e9, "1e3" → 1000. */
export function parseMem(q?: string): number {
  if (!q) return NaN;
  const m = /^([0-9.eE+-]+?)([KMGT]i|[kKMGTm])?$/.exec(q);
  if (!m) return NaN;
  return Number(m[1]) * (m[2] ? MEM_SUFFIX[m[2]] : 1);
}

/** 120 → "120m", 1500 → "1.5" (cores, as Kubernetes writes them). */
export function formatCpu(milli: number): string {
  if (!Number.isFinite(milli) || milli < 0) return '—';
  if (milli < 1000) return `${Math.round(milli)}m`;
  return `${+(milli / 1000).toFixed(milli < 10_000 ? 2 : 1)}`;
}

/** Bytes in Kubernetes binary units: 432013312 → "412Mi", 1.5 GiB → "1.5Gi". */
export function formatMem(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return '—';
  const units: Array<[string, number]> = [['Gi', 2 ** 30], ['Mi', 2 ** 20], ['Ki', 2 ** 10]];
  for (const [u, size] of units) {
    if (bytes >= size) {
      const v = bytes / size;
      return `${v >= 10 ? Math.round(v) : +v.toFixed(1)}${u}`;
    }
  }
  return `${bytes}B`;
}
