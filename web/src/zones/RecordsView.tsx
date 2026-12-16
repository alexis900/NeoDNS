import { useCallback, useEffect, useState } from 'react';
import {
  Alert,
  Badge,
  Button,
  ConfirmDialog,
  EmptyState,
  LoadingState,
  PageHeader,
  Pagination,
  SearchField,
  Stack,
  Table,
  useToast,
  type TableColumn,
} from '@neoui/react';
import type {
  ApiClient,
  DnsRecord,
  RecordInput,
  RecordTypeInfo,
  RecordUpdate,
  Zone,
} from '../api/types.js';
import { ApiRequestError } from '../api/http.js';
import { useI18n } from '../i18n.js';
import { RecordDialog } from './RecordDialog.js';
import { RecordHistoryCard } from './RecordHistoryCard.js';
import { ZoneConfigHistoryCard } from './ZoneConfigHistoryCard.js';

const PAGE_SIZE = 50;

export function RecordsView({
  client,
  zone,
  canWrite,
  canWriteZone,
  onSessionExpired,
  onEditZone,
  onDeleteZone,
  onZoneRestored,
}: {
  client: ApiClient;
  zone: Zone;
  canWrite: boolean;
  canWriteZone: boolean;
  onSessionExpired: () => void;
  onEditZone: () => void;
  onDeleteZone: () => void;
  onZoneRestored?: (zone: Zone) => void;
}) {
  const { t } = useI18n();
  const { notify } = useToast();
  const [records, setRecords] = useState<DnsRecord[] | null>(null);
  const [recordTypes, setRecordTypes] = useState<RecordTypeInfo[]>([]);
  const [typesError, setTypesError] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [dialogOpen, setDialogOpen] = useState(false);
  const [editing, setEditing] = useState<DnsRecord | null>(null);
  const [formError, setFormError] = useState<string | null>(null);
  const [pending, setPending] = useState(false);
  const [deleteTarget, setDeleteTarget] = useState<DnsRecord | null>(null);
  const [showHistory, setShowHistory] = useState(false);
  const [search, setSearch] = useState('');
  const [page, setPage] = useState(1);

  const handleError = useCallback(
    (error: unknown, fallback: string) => {
      if (error instanceof ApiRequestError && error.status === 401) {
        notify({ title: t('error.session'), tone: 'error' });
        onSessionExpired();
        return;
      }
      const description =
        error instanceof ApiRequestError && error.status === 403
          ? t('common.permissionDenied')
          : error instanceof Error
            ? error.message
            : undefined;
      notify({ title: fallback, description, tone: 'error' });
    },
    [notify, onSessionExpired, t],
  );

  const load = useCallback(async () => {
    setLoadError(null);
    try {
      const result = await client.listRecords(zone.id, {
        search: search.trim() || undefined,
        limit: PAGE_SIZE,
        offset: (page - 1) * PAGE_SIZE,
      });
      if (result.length === 0 && page > 1) {
        setPage((current) => Math.max(1, current - 1));
        return;
      }
      setRecords(result);
    } catch (error) {
      if (error instanceof ApiRequestError && error.status === 401) {
        onSessionExpired();
        return;
      }
      setLoadError(t('error.load'));
    }
  }, [client, onSessionExpired, page, search, t, zone.id]);

  useEffect(() => {
    const timer = setTimeout(() => {
      setRecords(null);
      void load();
    }, 250);
    return () => clearTimeout(timer);
  }, [load]);

  useEffect(() => {
    let active = true;
    setTypesError(false);
    void client
      .listRecordTypes()
      .then((types) => {
        if (active) setRecordTypes(types);
      })
      .catch(() => {
        if (active) {
          setRecordTypes([]);
          setTypesError(true);
        }
      });
    return () => {
      active = false;
    };
  }, [client]);

  function openCreate() {
    setEditing(null);
    setFormError(null);
    setDialogOpen(true);
  }

  function openEdit(record: DnsRecord) {
    setEditing(record);
    setFormError(null);
    setDialogOpen(true);
  }

  async function submit(input: RecordInput | RecordUpdate) {
    setPending(true);
    setFormError(null);
    try {
      if (editing) {
        await client.updateRecord(editing.id, input as RecordUpdate);
        notify({ title: t('records.updated'), tone: 'success' });
      } else {
        await client.createRecord(zone.id, input as RecordInput);
        notify({ title: t('records.created'), tone: 'success' });
      }
      setDialogOpen(false);
      await load();
    } catch (error) {
      if (error instanceof ApiRequestError && error.status === 401) {
        onSessionExpired();
        return;
      }
      setFormError(error instanceof Error ? error.message : t('error.save'));
    } finally {
      setPending(false);
    }
  }

  async function remove(record: DnsRecord) {
    setPending(true);
    try {
      await client.deleteRecord(record.id);
      setDeleteTarget(null);
      notify({ title: t('records.deleted'), tone: 'success' });
      await load();
    } catch (error) {
      handleError(error, t('error.delete'));
    } finally {
      setPending(false);
    }
  }

  const columns: TableColumn<DnsRecord>[] = [
    { key: 'name', header: t('common.name'), render: (row) => row.name },
    {
      key: 'type',
      header: t('common.type'),
      render: (row) => <Badge tone="info">{row.type}</Badge>,
      width: '6rem',
    },
    {
      key: 'value',
      header: t('common.value'),
      render: (row) => <span className="neodns-record-value">{row.value}</span>,
    },
    {
      key: 'ttl',
      header: t('common.ttl'),
      render: (row) => (row.ttl == null ? t('common.none') : row.ttl),
      width: '8rem',
    },
    ...(canWrite
      ? [
          {
            key: 'actions',
            header: t('common.actions'),
            align: 'end' as const,
            render: (row: DnsRecord) => (
              <div className="neodns-actions">
                <Button size="sm" variant="secondary" onClick={() => openEdit(row)}>
                  {t('common.edit')}
                </Button>
                <Button size="sm" variant="tertiary" onClick={() => setDeleteTarget(row)}>
                  {t('common.delete')}
                </Button>
              </div>
            ),
          },
        ]
      : []),
  ];

  return (
    <div className="neodns-main">
      <PageHeader
        title={t('records.title', { zone: zone.name })}
        description={
          zone.description ||
          `${zone.organization} · ${t('common.ttl')}: ${zone.default_ttl}`
        }
        actions={
          <div className="neodns-actions">
            <Button variant="secondary" onClick={() => setShowHistory((value) => !value)}>
              {showHistory ? t('history.hide') : t('history.show')}
            </Button>
            {canWrite ? (
              <Button onClick={openCreate}>{t('records.new')}</Button>
            ) : null}
            <Button
              variant="secondary"
              onClick={onEditZone}
              disabled={!canWriteZone}
            >
              {t('zones.editor.edit')}
            </Button>
            <Button
              variant="tertiary"
              onClick={onDeleteZone}
              disabled={!canWriteZone}
            >
              {t('common.delete')}
            </Button>
          </div>
        }
      />

      <div className="neodns-toolbar">
        <SearchField
          label={t('records.search')}
          value={search}
          onChange={(event) => {
            setSearch(event.target.value);
            setPage(1);
          }}
        />
      </div>

      {!canWrite ? <Alert tone="info">{t('permissions.readonly')}</Alert> : null}
      {zone.enabled === false ? (
        <Alert tone="warning" title={t('zones.disabled')}>
          <p>{t('zones.disabledNotice')}</p>
          <Button
            size="sm"
            variant="secondary"
            disabled={!canWriteZone}
            onClick={onEditZone}
          >
            {t('zones.reactivate')}
          </Button>
        </Alert>
      ) : null}
      {typesError ? <Alert tone="error" title={t('records.types.error')} /> : null}

      {loadError ? (
        <Alert tone="error" title={loadError}>
          <Button variant="secondary" size="sm" onClick={() => void load()}>
            {t('common.retry')}
          </Button>
        </Alert>
      ) : records === null ? (
        <LoadingState label={t('common.loading')} />
      ) : records.length === 0 ? (
        <EmptyState
          title={t('records.empty.title')}
          description={t('records.empty.body')}
        />
      ) : (
        <>
          <Table
            rows={records}
            columns={columns}
            getRowId={(row) => row.id}
            caption={t('records.title', { zone: zone.name })}
          />
          {records.length === PAGE_SIZE ? (
            <Pagination
              page={page}
              pageCount={page + 1}
              onPageChange={setPage}
              previousLabel={t('history.previous')}
              nextLabel={t('history.next')}
              pageLabel={(current, total) => t('history.page', { current, total })}
            />
          ) : null}
        </>
      )}

      {showHistory ? (
        <>
          <RecordHistoryCard
            client={client}
            zone={zone}
            canWrite={canWrite}
            onSessionExpired={onSessionExpired}
            onRestored={() => void load()}
          />
          <ZoneConfigHistoryCard
            client={client}
            zone={zone}
            canWrite={canWriteZone}
            onSessionExpired={onSessionExpired}
            onRestored={(restoredZone) => {
              onZoneRestored?.(restoredZone);
              void load();
            }}
          />
        </>
      ) : null}

      {canWrite ? (
        <Stack>
          <RecordDialog
            open={dialogOpen}
            record={editing}
            types={recordTypes}
            pending={pending}
            error={formError}
            onClose={() => setDialogOpen(false)}
            onSubmit={(input) => void submit(input)}
          />
          <ConfirmDialog
            open={deleteTarget !== null}
            title={t('records.delete.title')}
            closeLabel={t('common.close')}
            confirmLabel={t('common.delete')}
            cancelLabel={t('common.cancel')}
            pendingLabel={t('common.loading')}
            pending={pending}
            tone="danger"
            onClose={() => setDeleteTarget(null)}
            onConfirm={() => deleteTarget && void remove(deleteTarget)}
          >
            <p>{t('records.delete.body')}</p>
            {deleteTarget ? (
              <p className="neodns-record-value">
                {deleteTarget.name} {deleteTarget.type} {deleteTarget.value}
              </p>
            ) : null}
          </ConfirmDialog>
        </Stack>
      ) : null}
    </div>
  );
}
