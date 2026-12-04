import { describe, expect, it } from 'vitest';
import { envFromRows, envRows, mountRows } from './containerConfig';
import type { ContainerSpec, Volume } from './kubeTypes';

const c: ContainerSpec = {
  name: 'api',
  env: [
    { name: 'LOG_LEVEL', value: 'debug' },
    { name: 'EMPTY' },
    { name: 'DB_HOST', valueFrom: { configMapKeyRef: { name: 'app-cfg', key: 'db.host' } } },
    { name: 'DB_PASS', valueFrom: { secretKeyRef: { name: 'db', key: 'password', optional: true } } },
    { name: 'POD_IP', valueFrom: { fieldRef: { fieldPath: 'status.podIP' } } },
    { name: 'CPU', valueFrom: { resourceFieldRef: { resource: 'limits.cpu' } } },
  ],
  envFrom: [{ configMapRef: { name: 'app-cfg' }, prefix: 'APP_' }, { secretRef: { name: 'db' } }, {}],
  volumeMounts: [
    { name: 'cfg', mountPath: '/etc/app', readOnly: true },
    { name: 'tls', mountPath: '/certs/tls.crt', subPath: 'tls.crt' },
    { name: 'data', mountPath: '/data' },
    { name: 'tmp', mountPath: '/tmp' },
    { name: 'token', mountPath: '/var/run/secrets/kubernetes.io/serviceaccount', readOnly: true },
    { name: 'nfs', mountPath: '/share' },
    { name: 'gone', mountPath: '/gone' },
  ],
};
const volumes: Volume[] = [
  { name: 'cfg', configMap: { name: 'app-cfg' } },
  { name: 'tls', secret: { secretName: 'tls' } },
  { name: 'data', persistentVolumeClaim: { claimName: 'data-0' } },
  { name: 'tmp', emptyDir: { medium: 'Memory' } },
  { name: 'token', projected: { sources: [{ serviceAccountToken: {} }, { configMap: { name: 'kube-root-ca.crt' } }, { downwardAPI: {} }] } },
  { name: 'nfs', nfs: { server: 'x', path: '/' } },
];

describe('containerConfig', () => {
  it('names each env var with its source, never a referenced value', () => {
    expect(envRows(c)).toEqual([
      { name: 'LOG_LEVEL', type: 'literal', value: 'debug' },
      { name: 'EMPTY', type: 'literal', value: '' },
      { name: 'DB_HOST', type: 'ref', ref: { kind: 'ConfigMap', name: 'app-cfg', key: 'db.host' }, optional: false },
      { name: 'DB_PASS', type: 'ref', ref: { kind: 'Secret', name: 'db', key: 'password' }, optional: true },
      { name: 'POD_IP', type: 'field', text: 'fieldRef status.podIP' },
      { name: 'CPU', type: 'field', text: 'resourceFieldRef limits.cpu' },
    ]);
  });

  it('lists envFrom sources and skips an empty one', () => {
    expect(envFromRows(c)).toEqual([
      { ref: { kind: 'ConfigMap', name: 'app-cfg' }, prefix: 'APP_', optional: false },
      { ref: { kind: 'Secret', name: 'db' }, prefix: '', optional: false },
    ]);
  });

  it('resolves each mount to its volume', () => {
    expect(mountRows(c, volumes).map((m) => [m.path, m.readOnly, m.subPath, m.source])).toEqual([
      ['/etc/app', true, '', { type: 'ref', ref: { kind: 'ConfigMap', name: 'app-cfg' } }],
      ['/certs/tls.crt', false, 'tls.crt', { type: 'ref', ref: { kind: 'Secret', name: 'tls' } }],
      ['/data', false, '', { type: 'text', text: 'PVC data-0' }],
      ['/tmp', false, '', { type: 'text', text: 'emptyDir (Memory)' }],
      ['/var/run/secrets/kubernetes.io/serviceaccount', true, '', { type: 'text', text: 'projected (serviceAccountToken, ConfigMap kube-root-ca.crt, downwardAPI)' }],
      ['/share', false, '', { type: 'text', text: 'nfs' }],
      ['/gone', false, '', { type: 'text', text: '—' }],
    ]);
  });

  it('copes with a container without env or mounts', () => {
    expect(envRows({ name: 'x' })).toEqual([]);
    expect(envFromRows({ name: 'x' })).toEqual([]);
    expect(mountRows({ name: 'x' }, undefined)).toEqual([]);
  });
});
