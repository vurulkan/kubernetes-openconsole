// A recording's whole output in a read-only xterm.js terminal with scrollback and search: the
// asciinema player only draws the screen, so lines that scrolled off the top are gone there.
// The cast is replayed at its recorded size (resizes included) so full-screen programs and
// line wrapping come out as they did; then the rows fit the box and the view jumps to the end.
import React, { useEffect, useRef, useState } from 'react';
import { ChevronDown, ChevronUp } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { Terminal } from '@xterm/xterm';
import { FitAddon } from '@xterm/addon-fit';
import { SearchAddon, type ISearchOptions } from '@xterm/addon-search';
import '@xterm/xterm/css/xterm.css';
import { Button, Input, Spinner } from './ui';
import { parseCast } from '../utils/cast';

const SCROLLBACK = 100_000;
const SEARCH: ISearchOptions = {
  decorations: {
    matchBackground: '#713f12',
    matchOverviewRuler: '#ca8a04',
    activeMatchBackground: '#ca8a04',
    activeMatchColorOverviewRuler: '#fde047',
  },
};

export const CastOutput: React.FC<{ cast: string }> = ({ cast }) => {
  const { t } = useTranslation();
  const boxRef = useRef<HTMLDivElement | null>(null);
  const rootRef = useRef<HTMLDivElement | null>(null);
  const searchRef = useRef<SearchAddon | null>(null);
  const [ready, setReady] = useState(false);
  const [query, setQuery] = useState('');
  const [result, setResult] = useState<{ index: number; count: number } | null>(null);

  useEffect(() => {
    const box = boxRef.current;
    if (!box) return;
    const { cols, rows, events } = parseCast(cast);
    const term = new Terminal({
      cols,
      rows,
      scrollback: SCROLLBACK,
      disableStdin: true,
      cursorBlink: false,
      allowProposedApi: true, // search decorations
      fontFamily: '"Fira Code Variable", ui-monospace, SFMono-Regular, Menlo, monospace',
      fontSize: 13,
      theme: { background: '#020617', foreground: '#e2e8f0', selectionBackground: 'rgba(99,102,241,0.35)' },
    });
    const fit = new FitAddon();
    const search = new SearchAddon();
    term.loadAddon(fit);
    term.loadAddon(search);
    search.onDidChangeResults(({ resultIndex, resultCount }) => setResult({ index: resultIndex, count: resultCount }));
    searchRef.current = search;
    term.open(box);
    // Callbacks run between chunks, so a resize lands exactly where the recording had it.
    for (const ev of events) {
      if (ev.type === 'o') term.write(ev.data);
      else term.write('', () => term.resize(ev.cols, ev.rows));
    }
    let live = true;
    term.write('', () => {
      if (!live) return;
      const fitted = fit.proposeDimensions();
      // Rows only: changing the columns would re-wrap the output.
      if (fitted && fitted.rows > 0) term.resize(term.cols, fitted.rows);
      term.scrollToBottom();
      setReady(true);
    });
    return () => {
      live = false;
      searchRef.current = null;
      term.dispose();
    };
  }, [cast]);

  const find = (back: boolean) => {
    const s = searchRef.current;
    if (!s || !query) return;
    if (back) s.findPrevious(query, SEARCH);
    else s.findNext(query, SEARCH);
  };

  const count =
    result === null || !query
      ? ''
      : result.count === 0
        ? t('recordings.noMatches')
        : result.index >= 0
          ? t('recordings.matchOf', { current: result.index + 1, total: result.count })
          : t('recordings.matches', { count: result.count });

  return (
    <div
      ref={rootRef}
      className="flex h-full min-h-0 flex-col gap-2"
      onKeyDown={(e) => {
        // ⌘F / Ctrl+F: the terminal's own search (the browser's can't see the canvas).
        if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'f') {
          e.preventDefault();
          rootRef.current?.querySelector('input')?.focus();
        }
      }}
    >
      <div className="flex flex-wrap items-center gap-2">
        <Input
          value={query}
          onChange={(e) => {
            setQuery(e.target.value);
            if (!e.target.value) {
              searchRef.current?.clearDecorations();
              setResult(null);
            }
          }}
          onKeyDown={(e) => {
            if (e.key === 'Enter') {
              e.preventDefault();
              find(e.shiftKey);
            }
          }}
          placeholder={t('recordings.findPlaceholder')}
          aria-label={t('recordings.find')}
          className="w-64"
          disabled={!ready}
        />
        <Button variant="outline" size="md" onClick={() => find(true)} disabled={!ready || !query} aria-label={t('recordings.findPrevious')} title={t('recordings.findPrevious')}>
          <ChevronUp size={14} />
        </Button>
        <Button variant="outline" size="md" onClick={() => find(false)} disabled={!ready || !query} aria-label={t('recordings.findNext')} title={t('recordings.findNext')}>
          <ChevronDown size={14} />
        </Button>
        <span className="text-xs text-slate-500 dark:text-slate-400" aria-live="polite">
          {count}
        </span>
      </div>
      <div className="relative min-h-0 flex-1 overflow-x-auto rounded-xl bg-slate-950 p-2">
        {!ready && (
          <div className="absolute inset-0 flex items-center justify-center">
            <Spinner />
          </div>
        )}
        <div ref={boxRef} className="h-full" aria-label={t('recordings.output')} role="region" />
      </div>
    </div>
  );
};

export default CastOutput;
