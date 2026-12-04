// Admin → API keys: one key's details (owner, dates, clusters, namespaces, grants). Read-only;
// revoke is the only action, as in the table.
import React from 'react';
import { Ban } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { Drawer } from '../../components/Drawer';
import { Badge, Button } from '../../components/ui';
import type { AdminApiKey } from '../../services/api';
import { formatDateTime } from '../../utils/format';
import { Fields, Section } from '../dashboard/DetailParts';
import { ExpiryBadge, dangerous } from '../apikeys/ApiKeyParts';

/** "pods: list, get, exec": a key's grants by resource, in the order they come. */
const grantsByResource = (grants: string[]): Array<[string, string[]]> => {
  const out = new Map<string, string[]>();
  for (const g of grants) {
    const [resource, action] = g.split(':');
    out.set(resource, [...(out.get(resource) ?? []), action]);
  }
  return [...out];
};

export const ApiKeyDrawer: React.FC<{
  apiKey: AdminApiKey | null;
  clusterNames: string[];
  onRevoke: (k: AdminApiKey) => void;
  onClose: () => void;
}> = ({ apiKey: k, clusterNames, onRevoke, onClose }) => {
  const { t } = useTranslation();
  if (!k) return null;
  return (
    <Drawer
      open
      onClose={onClose}
      width="md"
      title={k.name}
      description={`${k.owner} · ${k.prefix}…`}
      footer={
        k.status === 'active' ? (
          <Button variant="danger" size="sm" onClick={() => onRevoke(k)}>
            <Ban size={13} />
            {t('apiKeys.revoke')}
          </Button>
        ) : undefined
      }
    >
      <div className="flex flex-col gap-6">
        <Section title={t('dashboard.detail.summary')}>
          <Fields
            rows={[
              [t('adminApiKeys.owner'), k.owner],
              [t('apiKeys.key'), `${k.prefix}…`],
              ...(k.note ? ([[t('apiKeys.note'), k.note]] as Array<[string, React.ReactNode]>) : []),
              [t('adminApiKeys.created'), formatDateTime(k.createdAt)],
              [
                t('apiKeys.lastUsed'),
                k.lastUsedAt ? `${formatDateTime(k.lastUsedAt)}${k.lastUsedIp ? ` · ${k.lastUsedIp}` : ''}` : '—',
              ],
              [t('apiKeys.expiry'), <ExpiryBadge key="e" apiKey={k} />],
            ]}
          />
        </Section>

        <Section title={t('apiKeys.scope')}>
          <Fields
            rows={[
              [t('adminApiKeys.clusters'), clusterNames.join(', ')],
              [
                t('apiKeys.namespaces'),
                k.allNamespaces ? t('adminApiKeys.allNamespaces') : k.namespaces.join(', ') || '—',
              ],
            ]}
          />
        </Section>

        <Section
          title={t('apiKeys.permissions')}
          aside={
            <span className="flex flex-wrap gap-1">
              {dangerous(k.grants, k.adminScope).map((d) => (
                <Badge key={d} variant="error" className="!px-1.5 !py-0 font-mono text-[10px]">
                  {d}
                </Badge>
              ))}
            </span>
          }
        >
          {k.grants.length ? (
            <dl className="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1.5 text-xs">
              {grantsByResource(k.grants).map(([resource, actions]) => (
                <React.Fragment key={resource}>
                  <dt className="font-mono text-slate-500 dark:text-slate-400">{resource}</dt>
                  <dd className="flex flex-wrap gap-1 font-mono text-slate-800 dark:text-slate-200">
                    {actions.map((a) => (
                      <span
                        key={a}
                        className={
                          // The same grants dangerous() badges.
                          dangerous([`${resource}:${a}`], false).length ? 'font-semibold text-rose-600 dark:text-rose-300' : ''
                        }
                      >
                        {a}
                      </span>
                    ))}
                  </dd>
                </React.Fragment>
              ))}
            </dl>
          ) : (
            <p className="text-xs text-slate-500 dark:text-slate-400">—</p>
          )}
        </Section>
      </div>
    </Drawer>
  );
};
