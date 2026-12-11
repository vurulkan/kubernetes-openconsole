// An asciicast v2 recording (backend/internal/recording) read for the "Full output" view:
// the terminal size from the header, then the output and resize events in order.
// Input events ("i") and markers are not part of what the terminal showed.

export type CastEvent = { type: 'o'; data: string } | { type: 'r'; cols: number; rows: number };
export type ParsedCast = { cols: number; rows: number; events: CastEvent[] };

export function parseCast(cast: string): ParsedCast {
  const lines = cast.split('\n');
  let cols = 80;
  let rows = 24;
  try {
    const header = JSON.parse(lines[0] ?? '');
    if (header.width > 0) cols = header.width;
    if (header.height > 0) rows = header.height;
  } catch {
    // no header: an 80×24 terminal, as the player assumes
  }
  const events: CastEvent[] = [];
  for (const line of lines.slice(1)) {
    if (!line.trim()) continue;
    let ev: unknown;
    try {
      ev = JSON.parse(line);
    } catch {
      continue; // a line cut short (truncated recording)
    }
    if (!Array.isArray(ev) || typeof ev[2] !== 'string') continue;
    if (ev[1] === 'o') events.push({ type: 'o', data: ev[2] });
    else if (ev[1] === 'r') {
      const m = /^(\d+)x(\d+)$/.exec(ev[2]);
      if (m) events.push({ type: 'r', cols: Number(m[1]), rows: Number(m[2]) });
    }
  }
  return { cols, rows, events };
}
