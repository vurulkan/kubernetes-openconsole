// Where a container's environment variables and mounts come from, for the pod and
// workload drawers. Names and sources only: a ConfigMap's or Secret's value is never
// read here; a literal value is in the pod spec already (the YAML view shows it).
import type { ContainerSpec, Volume } from './kubeTypes';

/** A ConfigMap or Secret the drawer can link to (key: the one an env var reads). */
export type ObjectRef = { kind: 'ConfigMap' | 'Secret'; name: string; key?: string };

export type EnvRow =
  | { name: string; type: 'literal'; value: string }
  | { name: string; type: 'ref'; ref: ObjectRef; optional: boolean }
  | { name: string; type: 'field'; text: string };

/** envFrom: every key of a ConfigMap or Secret, with an optional name prefix. */
export type EnvFromRow = { ref: ObjectRef; prefix: string; optional: boolean };

export type MountSource = { type: 'ref'; ref: ObjectRef } | { type: 'text'; text: string };
export type MountRow = { path: string; readOnly: boolean; subPath: string; source: MountSource };

export const envRows = (c: ContainerSpec): EnvRow[] =>
  (c.env ?? []).map((e): EnvRow => {
    const from = e.valueFrom;
    if (from?.configMapKeyRef) {
      const r = from.configMapKeyRef;
      return { name: e.name, type: 'ref', ref: { kind: 'ConfigMap', name: r.name ?? '', key: r.key }, optional: !!r.optional };
    }
    if (from?.secretKeyRef) {
      const r = from.secretKeyRef;
      return { name: e.name, type: 'ref', ref: { kind: 'Secret', name: r.name ?? '', key: r.key }, optional: !!r.optional };
    }
    if (from?.fieldRef) return { name: e.name, type: 'field', text: `fieldRef ${from.fieldRef.fieldPath ?? ''}` };
    if (from?.resourceFieldRef) {
      const r = from.resourceFieldRef;
      return { name: e.name, type: 'field', text: `resourceFieldRef ${r.resource ?? ''}${r.containerName ? ` (${r.containerName})` : ''}` };
    }
    return { name: e.name, type: 'literal', value: e.value ?? '' };
  });

export const envFromRows = (c: ContainerSpec): EnvFromRow[] =>
  (c.envFrom ?? []).flatMap((f): EnvFromRow[] => {
    const prefix = f.prefix ?? '';
    if (f.configMapRef) return [{ ref: { kind: 'ConfigMap', name: f.configMapRef.name ?? '' }, prefix, optional: !!f.configMapRef.optional }];
    if (f.secretRef) return [{ ref: { kind: 'Secret', name: f.secretRef.name ?? '' }, prefix, optional: !!f.secretRef.optional }];
    return [];
  });

/** What a volume is, named the way kubectl describe does; ConfigMap and Secret volumes as links. */
export const volumeSource = (v: Volume | undefined): MountSource => {
  if (!v) return { type: 'text', text: '—' };
  if (v.configMap) return { type: 'ref', ref: { kind: 'ConfigMap', name: v.configMap.name ?? '' } };
  if (v.secret) return { type: 'ref', ref: { kind: 'Secret', name: v.secret.secretName ?? '' } };
  if (v.persistentVolumeClaim) return { type: 'text', text: `PVC ${v.persistentVolumeClaim.claimName ?? ''}` };
  if (v.hostPath) return { type: 'text', text: `hostPath ${v.hostPath.path ?? ''}` };
  if (v.emptyDir) return { type: 'text', text: v.emptyDir.medium ? `emptyDir (${v.emptyDir.medium})` : 'emptyDir' };
  if (v.projected) {
    const parts = (v.projected.sources ?? []).map((s) =>
      s.configMap ? `ConfigMap ${s.configMap.name ?? ''}` : s.secret ? `Secret ${s.secret.name ?? ''}` : Object.keys(s)[0] ?? '',
    );
    return { type: 'text', text: `projected (${parts.filter(Boolean).join(', ')})` };
  }
  // nfs, csi, downwardAPI, ephemeral, …: the source's field name says enough.
  return { type: 'text', text: Object.keys(v).find((k) => k !== 'name') ?? v.name };
};

export const mountRows = (c: ContainerSpec, volumes: Volume[] | undefined): MountRow[] =>
  (c.volumeMounts ?? []).map((m) => ({
    path: m.mountPath,
    readOnly: !!m.readOnly,
    subPath: m.subPath ?? m.subPathExpr ?? '',
    source: volumeSource(volumes?.find((v) => v.name === m.name)),
  }));
