// A container's environment variables and mounts in the pod and workload drawers:
// names and where each comes from. A literal value starts masked (the eye shows
// it; it is in the pod spec already); ConfigMap / Secret values are never shown,
// their names open the ConfigMap data / Secret keys dialog over the drawer.
import React, { useState } from 'react';
import { Eye, EyeOff } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import type { ContainerSpec, Volume } from '../../utils/kubeTypes';
import { envFromRows, envRows, mountRows, type MountSource, type ObjectRef } from '../../utils/containerConfig';

/** Opens a ConfigMap's data or a Secret's keys, with `key` marked; unset = no permission, a plain name. */
export type OpenRef = (ref: ObjectRef) => void;

const FOLD = 10;
const linkClass =
  'text-brand-600 underline-offset-2 hover:underline focus:outline-none focus-visible:ring-2 focus-visible:ring-brand-500/60 dark:text-brand-300';
const muted = 'text-slate-500 dark:text-slate-400';

const RefText: React.FC<{ value: ObjectRef; open?: OpenRef }> = ({ value, open }) => (
  <>
    <span className={muted}>{value.kind} </span>
    {open ? (
      <button type="button" className={linkClass} onClick={() => open(value)}>
        {value.name}
      </button>
    ) : (
      value.name
    )}
    {value.key !== undefined && <span className={muted}> / {value.key}</span>}
  </>
);

const Group: React.FC<{ title: string; rows: Array<[React.ReactNode, React.ReactNode]> }> = ({ title, rows }) => {
  const { t } = useTranslation();
  const [all, setAll] = useState(false);
  if (!rows.length) return null;
  const shown = all ? rows : rows.slice(0, FOLD);
  return (
    <div className="flex flex-col gap-1">
      <h4 className={`text-xs ${muted}`}>{title}</h4>
      <dl className="grid grid-cols-[minmax(0,max-content)_1fr] gap-x-4 gap-y-1 pl-2 text-xs">
        {shown.map(([k, v], i) => (
          <React.Fragment key={i}>
            {/* Capped so a long mount path wraps instead of squeezing the source column. */}
            <dt className="min-w-0 max-w-[16rem] break-all font-mono text-slate-700 dark:text-slate-300">{k}</dt>
            <dd className="min-w-0 break-words font-mono text-slate-800 dark:text-slate-200">{v}</dd>
          </React.Fragment>
        ))}
      </dl>
      {rows.length > FOLD && (
        <button type="button" className={`self-start pl-2 text-xs ${linkClass}`} onClick={() => setAll(!all)}>
          {all ? t('dashboard.detail.showFewer') : t('dashboard.detail.moreRows', { count: rows.length - FOLD })}
        </button>
      )}
    </div>
  );
};

const Literal: React.FC<{ name: string; value: string }> = ({ name, value }) => {
  const { t } = useTranslation();
  const [shown, setShown] = useState(false);
  const label = t(shown ? 'dashboard.detail.hideValue' : 'dashboard.detail.showValue', { name });
  return (
    <span className="inline-flex max-w-full items-start gap-1.5">
      <span className={muted}>{t('dashboard.detail.literal')}</span>
      {/* Before the value, so the toggle stays put when the value's width changes. */}
      <button
        type="button"
        aria-label={label}
        title={label}
        aria-pressed={shown}
        onClick={() => setShown(!shown)}
        className={`shrink-0 rounded p-0.5 ${muted} hover:text-slate-800 focus:outline-none focus-visible:ring-2 focus-visible:ring-brand-500/60 dark:hover:text-slate-100`}
      >
        {shown ? <EyeOff size={12} /> : <Eye size={12} />}
      </button>
      <span className="min-w-0 break-all">{shown ? value || '""' : '••••'}</span>
    </span>
  );
};

export const ContainerConfig: React.FC<{
  container: ContainerSpec;
  volumes?: Volume[];
  onOpenConfigMap?: OpenRef;
  onOpenSecret?: OpenRef;
}> = ({ container, volumes, onOpenConfigMap, onOpenSecret }) => {
  const { t } = useTranslation();
  const open = (r: ObjectRef) => (r.kind === 'ConfigMap' ? onOpenConfigMap : onOpenSecret);
  const optional = (o: boolean) => o && <span className={muted}> · {t('dashboard.detail.optional')}</span>;
  const source = (s: MountSource) => (s.type === 'ref' ? <RefText value={s.ref} open={open(s.ref)} /> : s.text);

  const env: Array<[React.ReactNode, React.ReactNode]> = [
    ...envRows(container).map((e): [React.ReactNode, React.ReactNode] => [
      e.name,
      e.type === 'literal' ? (
        <Literal name={e.name} value={e.value} />
      ) : e.type === 'ref' ? (
        <>
          <RefText value={e.ref} open={open(e.ref)} />
          {optional(e.optional)}
        </>
      ) : (
        <span className={muted}>{e.text}</span>
      ),
    ]),
    ...envFromRows(container).map((f): [React.ReactNode, React.ReactNode] => [
      <span key="k" className={muted}>envFrom</span>,
      <>
        <RefText value={f.ref} open={open(f.ref)} />
        <span className={muted}>
          {' · '}
          {t('dashboard.detail.allKeys')}
          {f.prefix && ` · ${t('dashboard.detail.prefix', { prefix: f.prefix })}`}
        </span>
        {optional(f.optional)}
      </>,
    ]),
  ];
  const mounts = mountRows(container, volumes).map((m): [React.ReactNode, React.ReactNode] => [
    m.path,
    <>
      <span className={muted}>← </span>
      {source(m.source)}
      {m.readOnly && <span className={muted}> · {t('dashboard.detail.readOnlyShort')}</span>}
      {m.subPath && <span className={muted}> · subPath {m.subPath}</span>}
    </>,
  ]);

  if (!env.length && !mounts.length) return null;
  return (
    <div className="flex flex-col gap-2">
      <Group title={t('dashboard.detail.env')} rows={env} />
      <Group title={t('dashboard.detail.mounts')} rows={mounts} />
    </div>
  );
};
