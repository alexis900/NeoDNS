import { useEffect, useState } from 'react';
import {
  Alert,
  Badge,
  Button,
  Card,
  DescriptionList,
  Grid,
  LoadingState,
  PageHeader,
  Stack,
  Table,
  type TableColumn,
} from '@neoui/react';
import type { ApiClient, ServicesStatus } from '../api/types.js';
import { ApiRequestError } from '../api/http.js';
import { useI18n } from '../i18n.js';
import { EngineControlCard } from './EngineControlCard.js';
import { EngineSettingsCard } from './EngineSettingsCard.js';
import { SettingsHistoryCard } from './SettingsHistoryCard.js';

export function ServicesView({
  client,
  permissions,
  onSessionExpired,
}: {
  client: ApiClient;
  permissions: string[];
  onSessionExpired: () => void;
}) {
  const { t, locale } = useI18n();
  const canPublication = permissions.includes('neodns.publication.read');
  const canRetry = permissions.includes('neodns.publication.retry');
  const canSettings = permissions.includes('neodns.settings.read');
  const [status, setStatus] = useState<ServicesStatus | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [retrying, setRetrying] = useState(false);
  const [settingsVersion, setSettingsVersion] = useState(0);

  async function load() {
    setLoading(true);
    setError(null);
    try {
      setStatus(await client.getServices());
    } catch (cause) {
      if (cause instanceof ApiRequestError && cause.status === 401) {
        onSessionExpired();
        return;
      }
      setError(
        cause instanceof ApiRequestError && cause.status === 403
          ? t('common.permissionDenied')
          : t('services.error'),
      );
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void load();
    // The refresh is driven by the button and by the first mount.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [client]);

  async function retry() {
    setRetrying(true);
    try {
      await client.retryPublications();
      await load();
    } catch (cause) {
      setError(
        cause instanceof ApiRequestError && cause.status === 403
          ? t('common.permissionDenied')
          : t('services.retryError'),
      );
    } finally {
      setRetrying(false);
    }
  }

  return (
    <div className="neodns-main">
      <PageHeader
        title={t('services.title')}
        description={t('services.description')}
        actions={
          <div className="neodns-actions">
            {canRetry ? (
              <Button
                variant="secondary"
                loading={retrying}
                onClick={() => void retry()}
              >
                {t('services.retry')}
              </Button>
            ) : null}
            <Button variant="secondary" loading={loading} onClick={() => void load()}>
              {t('services.refresh')}
            </Button>
          </div>
        }
      />

      {error ? <Alert tone="error">{error}</Alert> : null}
      {status === null && !error ? <LoadingState label={t('common.loading')} /> : null}

      {status ? (
        <Grid columns={2}>
          <Card>
            <Stack gap={3}>
              <h2 className="neodns-account__heading">{t('services.snapshot')}</h2>
              <Badge tone={status.snapshot.configured ? 'success' : 'warning'}>
                {status.snapshot.configured
                  ? t('services.configured')
                  : t('services.notConfigured')}
              </Badge>
              <DescriptionList
                items={[
                  {
                    term: t('services.version'),
                    description: (
                      <code className="neodns-account__subject">
                        {status.snapshot.version}
                      </code>
                    ),
                  },
                  { term: t('services.zones'), description: status.snapshot.zones },
                  { term: t('services.records'), description: status.snapshot.records },
                  {
                    term: t('services.endpoint'),
                    description: (
                      <code className="neodns-account__subject">
                        {status.snapshot.endpoint}
                      </code>
                    ),
                  },
                ]}
              />
            </Stack>
          </Card>

          <Card>
            <Stack gap={3}>
              <h2 className="neodns-account__heading">{t('services.bind')}</h2>
              {status.bind ? (
                <>
                  <Badge tone={status.bind.reachable ? 'success' : 'danger'}>
                    {status.bind.reachable
                      ? t('services.reachable')
                      : t('services.unreachable')}
                  </Badge>
                  <DescriptionList
                    items={[
                      { term: t('services.address'), description: status.bind.address },
                      { term: t('services.serverVersion'), description: status.version },
                      ...(status.agent && canPublication
                        ? [
                            {
                              term: t('services.agent'),
                              description: status.agent.stale
                                ? t('services.agentStale')
                                : t('services.agentActive'),
                            },
                            {
                              term: t('services.agentVersion'),
                              description: status.agent.agent_version ?? '—',
                            },
                            {
                              term: t('services.lastSeen'),
                              description: new Date(
                                status.agent.last_seen_at,
                              ).toLocaleString(locale),
                            },
                          ]
                        : []),
                    ]}
                  />
                </>
              ) : (
                <Alert tone="info">{t('services.noEngine')}</Alert>
              )}
            </Stack>
          </Card>
        </Grid>
      ) : null}

      {canPublication ? (
        <EngineControlCard
          client={client}
          permissions={permissions}
          onSessionExpired={onSessionExpired}
        />
      ) : null}

      {status?.publication ? (
        <Card>
          <Stack gap={3}>
            <h2 className="neodns-account__heading">{t('services.publication')}</h2>
            <Badge tone={status.publication.drift ? 'warning' : 'success'}>
              {status.publication.drift
                ? t('services.drift')
                : t('services.noDrift')}
            </Badge>
            <DescriptionList
              items={[
                {
                  term: t('services.appliedVersion'),
                  description: (
                    <code className="neodns-account__subject">
                      {status.publication.applied_version ?? t('account.none')}
                    </code>
                  ),
                },
                {
                  term: t('services.appliedAt'),
                  description: status.publication.applied_at
                    ? new Date(status.publication.applied_at).toLocaleString(locale)
                    : t('account.none'),
                },
                {
                  term: t('services.appliedZones'),
                  description: `${status.publication.applied_zones} / ${status.publication.total_zones}`,
                },
                {
                  term: t('services.failedZones'),
                  description: status.publication.failed_zones,
                },
                {
                  term: t('services.lastError'),
                  description: status.publication.last_error ?? t('account.none'),
                },
              ]}
            />
          </Stack>
        </Card>
      ) : null}

      {status?.publication ? (
        <Card>
          <Stack gap={3}>
            <h2 className="neodns-account__heading">{t('services.zoneStatus')}</h2>
            <Table
              rows={status.publication.zones}
              getRowId={(row) => row.zone_id}
              caption={t('services.zoneStatus')}
              empty={<span>{t('services.noZones')}</span>}
              columns={zoneColumns(t, locale)}
            />
          </Stack>
        </Card>
      ) : null}

      {canSettings ? (
        <>
          <EngineSettingsCard
            key={settingsVersion}
            client={client}
            permissions={permissions}
            onSessionExpired={onSessionExpired}
          />
          <SettingsHistoryCard
            client={client}
            canWrite={permissions.includes('neodns.settings.write')}
            onSessionExpired={onSessionExpired}
            onRestored={() => setSettingsVersion((current) => current + 1)}
          />
        </>
      ) : null}

      <Alert tone="info">{t('services.note')}</Alert>
    </div>
  );
}

function zoneColumns(
  t: (key: string) => string,
  locale: string,
): TableColumn<NonNullable<ServicesStatus['publication']>['zones'][number]>[] {
  return [
    { key: 'zone', header: t('services.zone'), render: (row) => row.zone_name },
    {
      key: 'state',
      header: t('services.state'),
      render: (row) => (
        <Badge
          tone={
            row.state === 'applied'
              ? 'success'
              : row.state === 'failed'
                ? 'danger'
                : 'warning'
          }
        >
          {row.state}
        </Badge>
      ),
    },
    {
      key: 'version',
      header: t('services.version'),
      render: (row) => (
        <code className="neodns-account__subject">{row.version.slice(0, 12)}…</code>
      ),
    },
    {
      key: 'updated',
      header: t('services.updatedAt'),
      render: (row) => new Date(row.updated_at).toLocaleString(locale),
    },
    {
      key: 'error',
      header: t('services.lastError'),
      render: (row) => row.error ?? t('account.none'),
    },
  ];
}
