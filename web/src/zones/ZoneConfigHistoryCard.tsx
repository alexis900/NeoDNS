import { useCallback, useEffect, useState } from 'react';
import {
  Alert,
  Badge,
  Button,
  Card,
  ConfirmDialog,
  LoadingState,
  Pagination,
  Stack,
  Table,
  useToast,
  type TableColumn,
} from '@neoui/react';
import type { ApiClient, Zone, ZoneConfigRevision } from '../api/types.js';
import { ApiRequestError } from '../api/http.js';
import { useI18n } from '../i18n.js';

const PAGE_SIZE = 25;

function actionTone(action: ZoneConfigRevision['action']) {
  return action === 'created'
    ? 'success'
    : action === 'restored'
      ? 'info'
      : 'neutral';
}

export function ZoneConfigHistoryCard({
  client,
  zone,
  canWrite,
  onSessionExpired,
  onRestored,
}: {
  client: ApiClient;
  zone: Zone;
  canWrite: boolean;
  onSessionExpired: () => void;
  onRestored: (zone: Zone) => void;
}) {
  const { t, locale } = useI18n();
  const { notify } = useToast();
  const [revisions, setRevisions] = useState<ZoneConfigRevision[] | null>(null);
  const [page, setPage] = useState(1);
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState(false);
  const [restoreTarget, setRestoreTarget] = useState<ZoneConfigRevision | null>(null);

  const load = useCallback(async () => {
    setError(null);
    try {
      const result = await client.listZoneConfigHistory(zone.id, {
        limit: PAGE_SIZE,
        offset: (page - 1) * PAGE_SIZE,
      });
      if (result.length === 0 && page > 1) {
        setPage((current) => Math.max(1, current - 1));
        return;
      }
      setRevisions(result);
    } catch (cause) {
      if (cause instanceof ApiRequestError && cause.status === 401) {
        onSessionExpired();
        return;
      }
      setError(
        cause instanceof ApiRequestError && cause.status === 403
          ? t('common.permissionDenied')
          : t('zoneHistory.error'),
      );
    }
  }, [client, onSessionExpired, page, t, zone.id]);

  useEffect(() => {
    setRevisions(null);
    void load();
  }, [load]);

  async function restore(revision: ZoneConfigRevision) {
    setPending(true);
    try {
      const restored = await client.restoreZoneConfig(zone.id, revision.id);
      setRestoreTarget(null);
      notify({ title: t('zoneHistory.restored'), tone: 'success' });
      await load();
      onRestored(restored);
    } catch (cause) {
      if (cause instanceof ApiRequestError && cause.status === 401) {
        onSessionExpired();
        return;
      }
      notify({
        title: t('zoneHistory.restoreError'),
        description:
          cause instanceof Error ? cause.message : t('common.permissionDenied'),
        tone: 'error',
      });
    } finally {
      setPending(false);
    }
  }

  const columns: TableColumn<ZoneConfigRevision>[] = [
    {
      key: 'when',
      header: t('zoneHistory.when'),
      render: (row) => new Date(row.created_at).toLocaleString(locale),
    },
    {
      key: 'action',
      header: t('zoneHistory.action'),
      render: (row) => (
        <Badge tone={actionTone(row.action)}>
          {t(`zoneHistory.action.${row.action}`)}
        </Badge>
      ),
    },
    {
      key: 'changes',
      header: t('zoneHistory.changes'),
      render: (row) => (
        <div className="neodns-history__changes">
          {row.changes.length === 0 ? (
            <span className="neodns-account__note">{t('account.none')}</span>
          ) : (
            row.changes.map((change) => (
              <div key={change.field}>
                <strong>{change.field}</strong>{' '}
                <span className="neodns-diff__line--removed">
                  {change.before ?? '—'}
                </span>{' '}
                →{' '}
                <span className="neodns-diff__line--added">
                  {change.after ?? '—'}
                </span>
              </div>
            ))
          )}
        </div>
      ),
    },
    {
      key: 'actor',
      header: t('zoneHistory.actor'),
      render: (row) => row.actor_email ?? '—',
    },
    ...(canWrite
      ? [
          {
            key: 'actions',
            header: t('common.actions'),
            align: 'end' as const,
            render: (row: ZoneConfigRevision) => (
              <Button
                size="sm"
                variant="secondary"
                onClick={() => setRestoreTarget(row)}
              >
                {t('zoneHistory.restore')}
              </Button>
            ),
          },
        ]
      : []),
  ];

  const pageCount = revisions && revisions.length === PAGE_SIZE ? page + 1 : page;

  return (
    <Card>
      <Stack gap={3}>
        <h2 className="neodns-account__heading">{t('zoneHistory.title')}</h2>
        <p className="neodns-account__note">{t('zoneHistory.description')}</p>
        {error ? <Alert tone="error">{error}</Alert> : null}
        {revisions === null ? (
          <LoadingState label={t('common.loading')} />
        ) : (
          <Table
            rows={revisions}
            columns={columns}
            getRowId={(row) => String(row.id)}
            caption={t('zoneHistory.title')}
            empty={<span>{t('zoneHistory.empty')}</span>}
          />
        )}
        {(revisions?.length ?? 0) > 0 ? (
          <Pagination
            page={page}
            pageCount={pageCount}
            onPageChange={setPage}
            previousLabel={t('zoneHistory.previous')}
            nextLabel={t('zoneHistory.next')}
            pageLabel={(current, total) =>
              t('zoneHistory.page', { current, total })
            }
          />
        ) : null}
      </Stack>

      <ConfirmDialog
        open={restoreTarget !== null}
        title={t('zoneHistory.restoreTitle')}
        closeLabel={t('common.close')}
        confirmLabel={t('zoneHistory.restore')}
        cancelLabel={t('common.cancel')}
        pendingLabel={t('common.loading')}
        pending={pending}
        tone="danger"
        onClose={() => setRestoreTarget(null)}
        onConfirm={() => restoreTarget && void restore(restoreTarget)}
      >
        <p>{t('zoneHistory.restoreBody')}</p>
        {restoreTarget ? (
          <p className="neodns-account__note">
            {new Date(restoreTarget.created_at).toLocaleString(locale)}
          </p>
        ) : null}
      </ConfirmDialog>
    </Card>
  );
}
