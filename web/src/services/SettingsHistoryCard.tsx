import { useCallback, useEffect, useState } from 'react';
import {
  Alert,
  Badge,
  Button,
  Card,
  ConfirmDialog,
  Dialog,
  FormActions,
  LoadingState,
  Pagination,
  Stack,
  Table,
  useToast,
  type TableColumn,
} from '@neoui/react';
import type {
  ApiClient,
  DnsSettings,
  SettingsRevision,
  SettingsRevisionSummary,
} from '../api/types.js';
import { ApiRequestError } from '../api/http.js';
import { useI18n } from '../i18n.js';

const PAGE_SIZE = 25;

function actionTone(action: SettingsRevisionSummary['action']) {
  return action === 'created'
    ? 'success'
    : action === 'restored'
      ? 'info'
      : 'neutral';
}

function formatValue(value: unknown): string {
  if (value === null || value === undefined) return '—';
  if (Array.isArray(value)) return value.length === 0 ? '—' : value.join(', ');
  if (typeof value === 'object') return JSON.stringify(value);
  return String(value);
}

export function SettingsHistoryCard({
  client,
  canWrite,
  onSessionExpired,
  onRestored,
}: {
  client: ApiClient;
  canWrite: boolean;
  onSessionExpired: () => void;
  onRestored: (settings: DnsSettings) => void;
}) {
  const { t, locale } = useI18n();
  const { notify } = useToast();
  const [revisions, setRevisions] = useState<SettingsRevisionSummary[] | null>(null);
  const [page, setPage] = useState(1);
  const [error, setError] = useState<string | null>(null);
  const [detail, setDetail] = useState<SettingsRevision | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [restoreTarget, setRestoreTarget] = useState<SettingsRevision | null>(null);
  const [pending, setPending] = useState(false);

  const load = useCallback(async () => {
    setError(null);
    try {
      const result = await client.listDnsSettingsRevisions({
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
      if (cause instanceof ApiRequestError && cause.status === 403) {
        setRevisions([]);
        return;
      }
      setError(t('settingsHistory.error'));
    }
  }, [client, onSessionExpired, page, t]);

  useEffect(() => {
    setRevisions(null);
    void load();
  }, [load]);

  async function openDetail(revision: SettingsRevisionSummary) {
    setDetailLoading(true);
    setError(null);
    try {
      setDetail(await client.getDnsSettingsRevision(revision.id));
    } catch (cause) {
      if (cause instanceof ApiRequestError && cause.status === 401) {
        onSessionExpired();
        return;
      }
      if (cause instanceof ApiRequestError && cause.status === 403) {
        setDetail(null);
        return;
      }
      setError(t('settingsHistory.error'));
    } finally {
      setDetailLoading(false);
    }
  }

  async function restore(revision: SettingsRevision) {
    setPending(true);
    try {
      const settings = await client.restoreDnsSettingsRevision(revision.id);
      setRestoreTarget(null);
      setDetail(null);
      notify({ title: t('settingsHistory.restored'), tone: 'success' });
      await load();
      onRestored(settings);
    } catch (cause) {
      if (cause instanceof ApiRequestError && cause.status === 401) {
        onSessionExpired();
        return;
      }
      notify({
        title: t('settingsHistory.restoreError'),
        description:
          cause instanceof Error ? cause.message : t('common.permissionDenied'),
        tone: 'error',
      });
    } finally {
      setPending(false);
    }
  }

  const columns: TableColumn<SettingsRevisionSummary>[] = [
    {
      key: 'when',
      header: t('settingsHistory.when'),
      render: (row) => new Date(row.created_at).toLocaleString(locale),
    },
    {
      key: 'action',
      header: t('settingsHistory.action'),
      render: (row) => (
        <Badge tone={actionTone(row.action)}>
          {t(`settingsHistory.action.${row.action}`)}
        </Badge>
      ),
    },
    {
      key: 'actor',
      header: t('settingsHistory.actor'),
      render: (row) => row.actor_email ?? '—',
    },
    {
      key: 'hash',
      header: t('settingsHistory.hash'),
      render: (row) => (
        <code className="neodns-account__subject">{row.config_hash.slice(0, 12)}…</code>
      ),
    },
    {
      key: 'actions',
      header: t('common.actions'),
      align: 'end',
      render: (row) => (
        <Button size="sm" variant="secondary" onClick={() => void openDetail(row)}>
          {t('settingsHistory.view')}
        </Button>
      ),
    },
  ];

  const pageCount = revisions && revisions.length === PAGE_SIZE ? page + 1 : page;

  return (
    <Card>
      <Stack gap={3}>
        <h2 className="neodns-account__heading">{t('settingsHistory.title')}</h2>
        <p className="neodns-account__note">{t('settingsHistory.description')}</p>
        {error ? <Alert tone="error">{error}</Alert> : null}
        {detailLoading ? <LoadingState label={t('common.loading')} /> : null}
        {revisions === null ? (
          <LoadingState label={t('common.loading')} />
        ) : (
          <Table
            rows={revisions}
            columns={columns}
            getRowId={(row) => String(row.id)}
            caption={t('settingsHistory.title')}
            empty={<span>{t('settingsHistory.empty')}</span>}
          />
        )}
        {(revisions?.length ?? 0) > 0 ? (
          <Pagination
            page={page}
            pageCount={pageCount}
            onPageChange={setPage}
            previousLabel={t('settingsHistory.previous')}
            nextLabel={t('settingsHistory.next')}
            pageLabel={(current, total) =>
              t('settingsHistory.page', { current, total })
            }
          />
        ) : null}
      </Stack>

      <Dialog
        open={detail !== null}
        title={t('settingsHistory.diffTitle')}
        closeLabel={t('common.close')}
        onClose={() => setDetail(null)}
        footer={
          <FormActions>
            <Button variant="secondary" onClick={() => setDetail(null)}>
              {t('common.close')}
            </Button>
            {canWrite && detail ? (
              <Button
                variant="tertiary"
                onClick={() => {
                  setRestoreTarget(detail);
                  setDetail(null);
                }}
              >
                {t('settingsHistory.restore')}
              </Button>
            ) : null}
          </FormActions>
        }
      >
        {detail ? (
          <Stack gap={3}>
            <p className="neodns-account__note">
              {new Date(detail.created_at).toLocaleString(locale)} ·{' '}
              {detail.actor_email ?? '—'}
            </p>
            {detail.changes.length === 0 ? (
              <Alert tone="info">{t('settingsHistory.noChanges')}</Alert>
            ) : (
              <Stack gap={2}>
                {detail.changes.map((change) => (
                  <div key={change.field} className="neodns-history__changes">
                    <strong>{change.field}</strong>{' '}
                    <span className="neodns-diff__line--removed">
                      {formatValue(change.before)}
                    </span>{' '}
                    →{' '}
                    <span className="neodns-diff__line--added">
                      {formatValue(change.after)}
                    </span>
                  </div>
                ))}
              </Stack>
            )}
          </Stack>
        ) : null}
      </Dialog>

      <ConfirmDialog
        open={restoreTarget !== null}
        title={t('settingsHistory.restoreTitle')}
        closeLabel={t('common.close')}
        confirmLabel={t('settingsHistory.restore')}
        cancelLabel={t('common.cancel')}
        pendingLabel={t('common.loading')}
        pending={pending}
        tone="danger"
        onClose={() => setRestoreTarget(null)}
        onConfirm={() => restoreTarget && void restore(restoreTarget)}
      >
        <p>{t('settingsHistory.restoreBody')}</p>
        {restoreTarget ? (
          <p className="neodns-account__note">
            {new Date(restoreTarget.created_at).toLocaleString(locale)} ·{' '}
            {restoreTarget.actor_email ?? '—'}
          </p>
        ) : null}
      </ConfirmDialog>
    </Card>
  );
}
