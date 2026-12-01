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
} from '@neoui/react';
import type { ApiClient, ServicesStatus } from '../api/types.js';
import { ApiRequestError } from '../api/http.js';
import { useI18n } from '../i18n.js';

export function ServicesView({
  client,
  onSessionExpired,
}: {
  client: ApiClient;
  onSessionExpired: () => void;
}) {
  const { t, locale } = useI18n();
  const [status, setStatus] = useState<ServicesStatus | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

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

  return (
    <div className="neodns-main">
      <PageHeader
        title={t('services.title')}
        description={t('services.description')}
        actions={
          <Button variant="secondary" loading={loading} onClick={() => void load()}>
            {t('services.refresh')}
          </Button>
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

      {status ? (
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
                  description: status.publication.applied_version ?? t('account.none'),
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

      <Alert tone="info">{t('services.note')}</Alert>
    </div>
  );
}
