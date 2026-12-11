// A recording's whole output in a read-only xterm.js terminal with scrollback and search: the
// asciinema player only draws the screen, so lines that scrolled off the top are gone there.
// The cast is replayed at its recorded size (resizes included) so full-screen programs and
// line wrapping come out as they did; then the rows fit the box and the view jumps to the end.
// ⌘F / Ctrl+F opens a find box over the terminal, like the YAML editor's (the browser's own
// find can't see lines xterm.js hasn't drawn).
import React, { useEffect, useRef, useState } from 'react';
import { ChevronDown, ChevronUp, Search, X } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { Terminal } from '@xterm/xterm';
import { FitAddon } from '@xterm/addon-fit';
import { SearchAddon, type ISearchOptions } from '@xterm/addon-search';
import '@xterm/xterm/css/xterm.css';
import { Spinner } from './ui';
import { parseCast } from '../utils/cast';

const SCROLLBACK = 100_000;
const FONT = 13;
const MIN_FONT = 10;
const SEARCH: ISearchOptions = {
  decorations: {
    // Decorations can't recolor the text (and take no alpha): a dark fill keeps every ANSI color
    // readable, the border marks the match.
    matchBackground: '#1e293b',
    matchBorder: '#a16207',
    matchOverviewRuler: '#ca8a04',
    activeMatchBackground: '#334155',
    activeMatchBorder: '#fde047',
    activeMatchColorOverviewRuler: '#fde047',
  },
};

export const CastOutput: React.FC<{ cast: string }> = ({ cast }) => {
  const { t } = useTranslation();
  const boxRef = useRef<HTMLDivElement | null>(null);
  const inputRef = useRef<HTMLInputElement | null>(null);
  const termRef = useRef<Terminal | null>(null);
  const searchRef = useRef<SearchAddon | null>(null);
  const [ready, setReady] = useState(false);
  const [finding, setFinding] = useState(false);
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
      fontSize: FONT,
      theme: { background: '#020617', foreground: '#e2e8f0', selectionBackground: 'rgba(99,102,241,0.35)' },
    });
    const fit = new FitAddon();
    const search = new SearchAddon();
    term.loadAddon(fit);
    term.loadAddon(search);
    search.onDidChangeResults(({ resultIndex, resultCount }) => setResult({ index: resultIndex, count: resultCount }));
    searchRef.current = search;
    termRef.current = term;
    // xterm.js swallows the keys it handles: let Esc (close) and ⌘F / Ctrl+F (find) reach the page.
    term.attachCustomKeyEventHandler((e) => e.key !== 'Escape' && !((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'f'));
    term.open(box);
    // Callbacks run between chunks, so a resize lands exactly where the recording had it.
    for (const ev of events) {
      if (ev.type === 'o') term.write(ev.data);
      else term.write('', () => term.resize(ev.cols, ev.rows));
    }
    let live = true;
    term.write('', () => {
      if (!live) return;
      // A recording from a wider terminal than this box: smaller type until its columns fit
      // (down to MIN_FONT, then the box scrolls sideways), like the player's own scaling.
      while ((term.options.fontSize ?? FONT) > MIN_FONT && (fit.proposeDimensions()?.cols ?? term.cols) < term.cols) {
        term.options.fontSize = (term.options.fontSize ?? FONT) - 0.5;
      }
      const fitted = fit.proposeDimensions();
      // Rows only: changing the columns would re-wrap the output.
      if (fitted && fitted.rows > 0) term.resize(term.cols, fitted.rows);
      term.scrollToBottom();
      setReady(true);
    });
    return () => {
      live = false;
      searchRef.current = null;
      termRef.current = null;
      term.dispose();
    };
  }, [cast]);

  // ⌘F / Ctrl+F anywhere in this dialog (not in a confirm over it) opens the box, or re-selects it.
  useEffect(() => {
    if (!ready) return;
    const onKey = (e: KeyboardEvent) => {
      if (!(e.metaKey || e.ctrlKey) || e.key.toLowerCase() !== 'f') return;
      const dialog = boxRef.current?.closest('[role="dialog"]');
      if (!dialog || !(e.target instanceof Node) || !dialog.contains(e.target)) return;
      e.preventDefault();
      setFinding(true);
      requestAnimationFrame(() => inputRef.current?.select());
    };
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
  }, [ready]);

  const find = (back: boolean) => {
    const s = searchRef.current;
    if (!s || !query) return;
    if (back) s.findPrevious(query, SEARCH);
    else s.findNext(query, SEARCH);
  };

  const closeFind = () => {
    searchRef.current?.clearDecorations();
    setResult(null);
    setFinding(false);
    termRef.current?.focus();
  };

  const count =
    result === null || !query
      ? ''
      : result.count === 0
        ? t('recordings.noMatches')
        : result.index >= 0
          ? `${result.index + 1}/${result.count}`
          : t('recordings.matches', { count: result.count });

  const iconButton =
    'cursor-pointer rounded p-1 text-slate-500 hover:text-slate-900 disabled:cursor-not-allowed disabled:opacity-40 dark:text-slate-400 dark:hover:text-slate-100';

  return (
    <div className="relative h-full min-h-0">
      <div className="h-full overflow-x-auto rounded-xl bg-slate-950 p-2">
        {!ready && (
          <div className="absolute inset-0 flex items-center justify-center">
            <Spinner />
          </div>
        )}
        <div ref={boxRef} className="h-full" aria-label={t('recordings.output')} role="region" />
      </div>
      {finding && (
        <div className="absolute right-6 top-2 z-10 flex items-center gap-1 rounded-lg border border-slate-300 bg-white py-0.5 pl-2 pr-1 shadow-elevated focus-within:border-brand-500 dark:border-slate-700 dark:bg-slate-900 dark:focus-within:border-brand-500">
          <Search size={14} className="text-slate-400" aria-hidden />
          <input
            ref={inputRef}
            type="text"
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
              } else if (e.key === 'Escape') {
                // Closes the box only; the next Esc closes the dialog.
                e.preventDefault();
                e.stopPropagation();
                closeFind();
              }
            }}
            aria-label={t('recordings.find')}
            placeholder={t('recordings.find')}
            className="w-48 bg-transparent py-1 text-xs text-slate-900 placeholder:text-slate-500 focus:outline-none focus-visible:shadow-none dark:text-slate-100 dark:placeholder:text-slate-400"
          />
          <span className="min-w-[2.5rem] text-right text-[11px] tabular-nums text-slate-600 dark:text-slate-300" aria-live="polite">
            {count}
          </span>
          <button type="button" onClick={() => find(true)} disabled={!query} aria-label={t('recordings.findPrevious')} title={t('recordings.findPrevious')} className={iconButton}>
            <ChevronUp size={14} />
          </button>
          <button type="button" onClick={() => find(false)} disabled={!query} aria-label={t('recordings.findNext')} title={t('recordings.findNext')} className={iconButton}>
            <ChevronDown size={14} />
          </button>
          <button type="button" onClick={closeFind} aria-label={t('actions.close')} title={t('actions.close')} className={iconButton}>
            <X size={14} />
          </button>
        </div>
      )}
    </div>
  );
};

export default CastOutput;
