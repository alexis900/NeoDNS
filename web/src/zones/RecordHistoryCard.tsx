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
import type { ApiClient, RecordRevision, Zone } from '../api/types.js';
import { ApiRequestError } from '../api/http.js';
import { useI18n } from '../i18n.js';

const PAGE_SIZE = 25;

function actionTone(action: RecordRevision['action']) {
  return action === 'deleted'
    ? 'danger'
    : action === 'restored'
      ? 'info'
      : action === 'created'
        ? 'success'
        : 'neutral';
}

export function RecordHistoryCard({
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
  onRestored: () => void;
}) {
  const { t, locale } = useI18n();
  const { notify } = useToast();
  const [revisions, setRevisions] = useState<RecordRevision[] | null>(null);
  const [page, setPage] = useState(1);
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState(false);
  const [restoreTarget, setRestoreTarget] = useState<RecordRevision | null>(null);

  const load = useCallback(async () => {
    setError(null);
    try {
      const result = await client.listRecordHistory(zone.id, {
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
          : t('history.error'),
      );
    }
  }, [client, onSessionExpired, page, t, zone.id]);

  useEffect(() => {
    setRevisions(null);
    void load();
  }, [load]);

  async function restore(revision: RecordRevision) {
    setPending(true);
    try {
      await client.restoreRecord(zone.id, revision.id);
      setRestoreTarget(null);
      notify({ title: t('history.restored'), tone: 'success' });
      await load();
      onRestored();
    } catch (cause) {
      if (cause instanceof ApiRequestError && cause.status === 401) {
        onSessionExpired();
        return;
      }
      notify({
        title: t('history.restoreError'),
        description:
          cause instanceof Error ? cause.message : t('common.permissionDenied'),
        tone: 'error',
      });
    } finally {
      setPending(false);
    }
  }

  const columns: TableColumn<RecordRevision>[] = [
    {
      key: 'when',
      header: t('history.when'),
      render: (row) => new Date(row.occurred_at).toLocaleString(locale),
    },
    {
      key: 'action',
      header: t('history.action'),
      render: (row) => (
        <Badge tone={actionTone(row.action)}>
          {t(`history.action.${row.action}`)}
        </Badge>
      ),
    },
    {
      key: 'record',
      header: t('history.record'),
      render: (row) => (
        <span className="neodns-record-value">
          {row.record.name} {row.record.type} {row.record.value}
        </span>
      ),
    },
    {
      key: 'changes',
      header: t('history.changes'),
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
      header: t('history.actor'),
      render: (row) => row.actor_email ?? '—',
    },
    ...(canWrite
      ? [
          {
            key: 'actions',
            header: t('common.actions'),
            align: 'end' as const,
            render: (row: RecordRevision) => (
              <Button
                size="sm"
                variant="secondary"
                onClick={() => setRestoreTarget(row)}
              >
                {t('history.restore')}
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
        <h2 className="neodns-account__heading">{t('history.title')}</h2>
        <p className="neodns-account__note">{t('history.description')}</p>
        {error ? <Alert tone="error">{error}</Alert> : null}
        {revisions === null ? (
          <LoadingState label={t('common.loading')} />
        ) : (
          <Table
            rows={revisions}
            columns={columns}
            getRowId={(row) => String(row.id)}
            caption={t('history.title')}
            empty={<span>{t('history.empty')}</span>}
          />
        )}
        {(revisions?.length ?? 0) > 0 ? (
          <Pagination
            page={page}
            pageCount={pageCount}
            onPageChange={setPage}
            previousLabel={t('history.previous')}
            nextLabel={t('history.next')}
            pageLabel={(current, total) => t('history.page', { current, total })}
          />
        ) : null}
      </Stack>

      <ConfirmDialog
        open={restoreTarget !== null}
        title={t('history.restoreTitle')}
        closeLabel={t('common.close')}
        confirmLabel={t('history.restore')}
        cancelLabel={t('common.cancel')}
        pendingLabel={t('common.loading')}
        pending={pending}
        tone="danger"
        onClose={() => setRestoreTarget(null)}
        onConfirm={() => restoreTarget && void restore(restoreTarget)}
      >
        <p>{t('history.restoreBody')}</p>
        {restoreTarget ? (
          <p className="neodns-record-value">
            {restoreTarget.record.name} {restoreTarget.record.type}{' '}
            {restoreTarget.record.value}
          </p>
        ) : null}
      </ConfirmDialog>
    </Card>
  );
}
