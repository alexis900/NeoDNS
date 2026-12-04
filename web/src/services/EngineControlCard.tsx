import { useCallback, useEffect, useState } from 'react';
import {
  Alert,
  Badge,
  Button,
  Card,
  ConfirmDialog,
  DescriptionList,
  Dialog,
  Disclosure,
  Stack,
  Table,
  TextField,
  useToast,
  type TableColumn,
} from '@neoui/react';
import type { AgentCommand, ApiClient, EngineStatus } from '../api/types.js';
import { ApiRequestError } from '../api/http.js';
import { useI18n } from '../i18n.js';

function formatUptime(seconds: number | null): string {
  if (seconds == null) return '—';
  const days = Math.floor(seconds / 86_400);
  const hours = Math.floor((seconds % 86_400) / 3_600);
  const minutes = Math.floor((seconds % 3_600) / 60);
  const parts: string[] = [];
  if (days > 0) parts.push(`${days}d`);
  if (hours > 0) parts.push(`${hours}h`);
  if (minutes > 0 || parts.length === 0) parts.push(`${minutes}m`);
  return parts.join(' ');
}

export function EngineControlCard({
  client,
  permissions,
  onSessionExpired,
}: {
  client: ApiClient;
  permissions: string[];
  onSessionExpired: () => void;
}) {
  const { t, locale } = useI18n();
  const { notify } = useToast();
  const canControl = permissions.includes('neodns.publication.control');
  const [status, setStatus] = useState<EngineStatus | null>(null);
  const [commands, setCommands] = useState<AgentCommand[]>([]);
  const [hidden, setHidden] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState<string | null>(null);
  const [freezeOpen, setFreezeOpen] = useState(false);
  const [freezeReason, setFreezeReason] = useState('');
  const [rollbackOpen, setRollbackOpen] = useState(false);

  const load = useCallback(async () => {
    setError(null);
    try {
      const [nextStatus, nextCommands] = await Promise.all([
        client.getEngineStatus(),
        client.listCommands(20),
      ]);
      setStatus(nextStatus);
      setCommands(nextCommands);
      setHidden(false);
    } catch (cause) {
      if (cause instanceof ApiRequestError && cause.status === 401) {
        onSessionExpired();
        return;
      }
      // The status and command endpoints are global: non-control customers get 403.
      if (cause instanceof ApiRequestError && cause.status === 403) {
        setHidden(true);
        return;
      }
      setError(t('engine.error'));
    }
  }, [client, onSessionExpired, t]);

  useEffect(() => {
    void load();
  }, [load]);

  async function run(key: string, action: () => Promise<unknown>, success: string) {
    setPending(key);
    setError(null);
    try {
      await action();
      notify({ title: success, tone: 'success' });
      setFreezeOpen(false);
      setRollbackOpen(false);
      setFreezeReason('');
      await load();
    } catch (cause) {
      if (cause instanceof ApiRequestError && cause.status === 401) {
        onSessionExpired();
        return;
      }
      notify({
        title: t('engine.commandError'),
        description:
          cause instanceof Error ? cause.message : t('common.permissionDenied'),
        tone: 'error',
      });
    } finally {
      setPending(null);
    }
  }

  if (hidden) return null;
  if (!status && !error) return null;

  const frozen = status?.frozen ?? false;
  const inSync = status?.zones.filter((zone) => zone.in_sync).length ?? 0;
  const zoneColumns: TableColumn<EngineStatus['zones'][number]>[] = [
    { key: 'zone', header: t('engine.zone'), render: (row) => row.name },
    {
      key: 'desired',
      header: t('engine.desiredSerial'),
      render: (row) => row.desired_serial,
      width: '8rem',
    },
    {
      key: 'served',
      header: t('engine.servedSerial'),
      render: (row) => (row.served_serial == null ? '—' : row.served_serial),
      width: '8rem',
    },
    {
      key: 'sync',
      header: t('engine.sync'),
      render: (row) => (
        <Badge tone={row.in_sync ? 'success' : 'warning'}>
          {row.in_sync ? t('engine.inSync') : t('engine.notInSync')}
        </Badge>
      ),
    },
    ...(canControl
      ? [
          {
            key: 'actions',
            header: t('common.actions'),
            align: 'end' as const,
            render: (row: EngineStatus['zones'][number]) => (
              <div className="neodns-actions">
                <Button
                  size="sm"
                  variant="secondary"
                  disabled={pending !== null}
                  onClick={() =>
                    void run(
                      `reload-${row.name}`,
                      () =>
                        client.enqueueCommand({
                          kind: 'reload',
                          payload: { zone: row.name },
                        }),
                      t('engine.reloadQueued'),
                    )
                  }
                >
                  {t('engine.reloadZone')}
                </Button>
                <Button
                  size="sm"
                  variant="tertiary"
                  disabled={pending !== null}
                  onClick={() =>
                    void run(
                      `notify-${row.name}`,
                      () =>
                        client.enqueueCommand({
                          kind: 'notify',
                          payload: { zone: row.name },
                        }),
                      t('engine.notifyQueued'),
                    )
                  }
                >
                  {t('engine.notifyZone')}
                </Button>
              </div>
            ),
          },
        ]
      : []),
  ];

  const commandColumns: TableColumn<AgentCommand>[] = [
    { key: 'kind', header: t('engine.commandKind'), render: (row) => row.kind },
    {
      key: 'state',
      header: t('engine.commandState'),
      render: (row) => (
        <Badge
          tone={
            row.state === 'done'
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
      key: 'created',
      header: t('engine.commandCreated'),
      render: (row) => new Date(row.created_at).toLocaleString(locale),
    },
    {
      key: 'result',
      header: t('engine.commandResult'),
      render: (row) => row.result ?? '—',
    },
  ];

  return (
    <>
      <Card>
        <Stack gap={3}>
          <div className="neodns-actions neodns-actions--between">
            <h2 className="neodns-account__heading">{t('engine.title')}</h2>
            <div className="neodns-actions">
              {canControl ? (
                frozen ? (
                  <Button
                    variant="secondary"
                    loading={pending === 'resume'}
                    disabled={pending !== null}
                    onClick={() =>
                      void run('resume', () => client.resumeEngine(), t('engine.resumed'))
                    }
                  >
                    {t('engine.resume')}
                  </Button>
                ) : (
                  <Button
                    variant="secondary"
                    disabled={pending !== null}
                    onClick={() => setFreezeOpen(true)}
                  >
                    {t('engine.freeze')}
                  </Button>
                )
              ) : null}
              {canControl ? (
                <Button
                  variant="secondary"
                  loading={pending === 'reload-all'}
                  disabled={pending !== null}
                  onClick={() =>
                    void run(
                      'reload-all',
                      () => client.enqueueCommand({ kind: 'reload' }),
                      t('engine.reloadQueued'),
                    )
                  }
                >
                  {t('engine.reloadAll')}
                </Button>
              ) : null}
              {canControl ? (
                <Button
                  variant="tertiary"
                  disabled={pending !== null}
                  onClick={() => setRollbackOpen(true)}
                >
                  {t('engine.rollback')}
                </Button>
              ) : null}
              <Button
                variant="secondary"
                loading={pending === 'refresh'}
                onClick={() => void run('refresh', load, t('engine.refreshed'))}
              >
                {t('services.refresh')}
              </Button>
            </div>
          </div>

          {error ? <Alert tone="error">{error}</Alert> : null}
          <Badge tone={frozen ? 'warning' : 'success'}>
            {frozen ? t('engine.frozen') : t('engine.active')}
          </Badge>
          {frozen && status?.freeze_reason ? (
            <Alert tone="warning" title={t('engine.frozen')}>
              {status.freeze_reason}
            </Alert>
          ) : null}

          {status ? (
            <>
              <DescriptionList
                items={[
                  { term: t('engine.engine'), description: status.engine },
                  {
                    term: t('engine.version'),
                    description: status.version ?? t('account.none'),
                  },
                  {
                    term: t('engine.uptime'),
                    description: formatUptime(status.uptime_seconds),
                  },
                  {
                    term: t('engine.lastReload'),
                    description: status.last_reload_at
                      ? new Date(status.last_reload_at).toLocaleString(locale)
                      : t('account.none'),
                  },
                  {
                    term: t('engine.agentVersion'),
                    description: status.agent_version ?? t('account.none'),
                  },
                  {
                    term: t('services.lastSeen'),
                    description: status.last_seen_at
                      ? new Date(status.last_seen_at).toLocaleString(locale)
                      : t('account.none'),
                  },
                  {
                    term: t('engine.zonesInSync'),
                    description: `${inSync} / ${status.zones.length}`,
                  },
                ]}
              />
              <Table
                rows={status.zones}
                columns={zoneColumns}
                getRowId={(row) => row.name}
                caption={t('engine.zones')}
                empty={<span>{t('engine.noZones')}</span>}
              />
              {status.raw ? (
                <Disclosure title={t('engine.raw')}>
                  <pre className="neodns-pre">{status.raw}</pre>
                </Disclosure>
              ) : null}
            </>
          ) : null}
        </Stack>
      </Card>

      <Card>
        <Stack gap={3}>
          <h2 className="neodns-account__heading">{t('engine.commands')}</h2>
          <Table
            rows={commands}
            columns={commandColumns}
            getRowId={(row) => row.id}
            caption={t('engine.commands')}
            empty={<span>{t('engine.noCommands')}</span>}
          />
        </Stack>
      </Card>

      <Dialog
        open={freezeOpen}
        title={t('engine.freezeTitle')}
        closeLabel={t('common.close')}
        onClose={() => setFreezeOpen(false)}
        footer={
          <div className="neodns-actions">
            <Button variant="secondary" onClick={() => setFreezeOpen(false)}>
              {t('common.cancel')}
            </Button>
            <Button
              loading={pending === 'freeze'}
              disabled={freezeReason.trim().length === 0 || pending !== null}
              onClick={() =>
                void run(
                  'freeze',
                  () => client.freezeEngine(freezeReason.trim()),
                  t('engine.frozenQueued'),
                )
              }
            >
              {t('engine.freezeConfirm')}
            </Button>
          </div>
        }
      >
        <Stack gap={3}>
          <p>{t('engine.freezeBody')}</p>
          <TextField
            label={t('engine.freezeReason')}
            hint={t('engine.freezeReasonHint')}
            value={freezeReason}
            onChange={(event) => setFreezeReason(event.target.value)}
          />
        </Stack>
      </Dialog>

      <ConfirmDialog
        open={rollbackOpen}
        title={t('engine.rollbackTitle')}
        closeLabel={t('common.close')}
        confirmLabel={t('engine.rollbackConfirm')}
        cancelLabel={t('common.cancel')}
        pendingLabel={t('common.loading')}
        pending={pending === 'rollback'}
        tone="danger"
        onClose={() => setRollbackOpen(false)}
        onConfirm={() =>
          void run(
            'rollback',
            () => client.enqueueCommand({ kind: 'rollback' }),
            t('engine.rollbackQueued'),
          )
        }
      >
        <p>{t('engine.rollbackBody')}</p>
      </ConfirmDialog>
    </>
  );
}
