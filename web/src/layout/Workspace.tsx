import { useState } from 'react';
import {
  AccountMenu,
  Alert,
  AppShell,
  Badge,
  Brand,
  Button,
  ConfirmDialog,
  EmptyState,
  Header,
  LoadingState,
  MenuItem,
  PageHeader,
  useToast,
} from '@neoui/react';
import type { ApiClient, Session, Zone, ZoneInput, ZoneWarning } from '../api/types.js';
import { ApiRequestError } from '../api/http.js';
import { useI18n } from '../i18n.js';
import { useTheme } from '../theme.js';
import { AccountView } from '../account/AccountView.js';
import { ServicesView } from '../services/ServicesView.js';
import { RecordsView } from '../zones/RecordsView.js';
import { ZoneDialog } from '../zones/ZoneDialog.js';
import { HeaderActions } from './HeaderActions.js';
import { ZoneSidebar } from './ZoneSidebar.js';
import { useChangelog } from './useChangelog.js';
import { useSystemInfo } from './useSystemInfo.js';
import { useZones } from './useZones.js';

export function Workspace({
  client,
  session,
  onSessionExpired,
}: {
  client: ApiClient;
  session: Session;
  onSessionExpired: () => void;
}) {
  const { t } = useI18n();
  const { resolved: theme, setTheme } = useTheme();
  const { notify } = useToast();
  const [view, setView] = useState<'zones' | 'account' | 'services'>('zones');
  const [zoneDialogOpen, setZoneDialogOpen] = useState(false);
  const [editingZone, setEditingZone] = useState<Zone | null>(null);
  const [zoneFormError, setZoneFormError] = useState<string | null>(null);
  const [zoneWarnings, setZoneWarnings] = useState<ZoneWarning[]>([]);
  const [pending, setPending] = useState(false);
  const [deleteTarget, setDeleteTarget] = useState<Zone | null>(null);

  const { zones, setZones, loadError, selectedId, setSelectedId, selected } = useZones({
    client,
    onSessionExpired,
    loadErrorMessage: t('error.load'),
  });
  const info = useSystemInfo(client);
  const changelog = useChangelog(client);

  const canWriteZones = session.permissions.includes('neodns.zone.write');
  const canWriteRecords = session.permissions.includes('neodns.record.write');
  const canAdmin = session.permissions.includes('neodns.admin');
  const canServices = session.permissions.includes('neodns.services.read');

  function openCreateZone() {
    setEditingZone(null);
    setZoneWarnings([]);
    setZoneFormError(null);
    setZoneDialogOpen(true);
  }

  function openEditZone(zone: Zone) {
    setEditingZone(zone);
    setZoneWarnings([]);
    setZoneFormError(null);
    setZoneDialogOpen(true);
    void client
      .getZoneWarnings(zone.id)
      .then((warnings) => setZoneWarnings(warnings))
      .catch((error: unknown) => {
        if (error instanceof ApiRequestError && error.status === 401) {
          onSessionExpired();
        }
      });
  }

  async function submitZone(input: ZoneInput) {
    setPending(true);
    setZoneFormError(null);
    try {
      if (editingZone) {
        const updated = await client.updateZone(editingZone.id, input);
        setZones((current) =>
          current?.map((zone) => (zone.id === updated.id ? updated : zone)) ?? [updated],
        );
        notify({ title: t('zones.updated'), tone: 'success' });
      } else {
        const created = await client.createZone(input);
        setZones((current) => [...(current ?? []), created]);
        setSelectedId(created.id);
        setView('zones');
        notify({ title: t('zones.created'), tone: 'success' });
      }
      setZoneDialogOpen(false);
    } catch (error) {
      if (error instanceof ApiRequestError && error.status === 401) {
        onSessionExpired();
        return;
      }
      setZoneFormError(error instanceof Error ? error.message : t('error.save'));
    } finally {
      setPending(false);
    }
  }

  async function deleteZone(zone: Zone) {
    setPending(true);
    try {
      await client.deleteZone(zone.id);
      const next = zones?.filter((item) => item.id !== zone.id) ?? [];
      setZones(next);
      setSelectedId((current) => (current === zone.id ? (next[0]?.id ?? null) : current));
      setDeleteTarget(null);
      notify({ title: t('zones.deleted'), tone: 'success' });
    } catch (error) {
      if (error instanceof ApiRequestError && error.status === 401) {
        onSessionExpired();
        return;
      }
      notify({
        title: t('error.delete'),
        description: error instanceof Error ? error.message : undefined,
        tone: 'error',
      });
    } finally {
      setPending(false);
    }
  }

  async function logout() {
    try {
      const url = await client.logout();
      window.location.assign(url ?? '/');
    } catch {
      onSessionExpired();
    }
  }

  const sidebar = (
    <ZoneSidebar
      zones={zones ?? []}
      selectedId={selectedId}
      view={view}
      canWriteZones={canWriteZones}
      canServices={canServices}
      onCreateZone={openCreateZone}
      onSelectZone={(zone) => {
        setSelectedId(zone.id);
        setView('zones');
      }}
      onOpenAccount={() => setView('account')}
      onOpenServices={() => setView('services')}
    />
  );

  const displayName = session.display_name ?? session.email ?? session.subject_id;
  const neoIdUrl = info?.issuer
    ? `${info.issuer.replace(/\/+$/, '')}/app/`
    : null;

  const header = (
    <Header
      className="neodns-header"
      organization={<Badge tone="neutral">{session.organization}</Badge>}
      actions={
        <HeaderActions
          canServices={canServices}
          onOpenServices={() => setView('services')}
          theme={theme}
          onToggleTheme={() => setTheme(theme === 'dark' ? 'light' : 'dark')}
        />
      }
      user={
        <AccountMenu
          name={displayName}
          email={session.email ?? undefined}
          triggerLabel={t('account.menu')}
          accountLabel={t('account.open')}
          onAccount={() => setView('account')}
          providerLabel={t('account.neoid')}
          providerDisabled={!neoIdUrl}
          onProvider={() => {
            if (neoIdUrl) {
              window.open(neoIdUrl, '_blank', 'noopener,noreferrer');
            }
          }}
          signOutLabel={t('logout')}
          onSignOut={() => void logout()}
        >
          {canServices ? (
            <MenuItem onSelect={() => setView('services')}>
              {t('services.title')}
            </MenuItem>
          ) : null}
        </AccountMenu>
      }
    >
      <Brand name={t('app.name')} tagline={t('app.tagline')} />
    </Header>
  );

  return (
    <AppShell
      header={header}
      sidebar={sidebar}
      openNavigationLabel={t('navigation.open')}
      closeNavigationLabel={t('navigation.close')}
    >
      {view === 'account' ? (
        <AccountView
          session={session}
          info={info}
          changelog={changelog}
          onLogout={() => void logout()}
        />
      ) : view === 'services' ? (
        <ServicesView
          client={client}
          permissions={session.permissions}
          onSessionExpired={onSessionExpired}
        />
      ) : loadError ? (
        <Alert tone="error" title={loadError}>
          <Button
            variant="secondary"
            size="sm"
            onClick={() => window.location.reload()}
          >
            {t('common.retry')}
          </Button>
        </Alert>
      ) : zones === null ? (
        <LoadingState label={t('common.loading')} />
      ) : selected ? (
        <RecordsView
          client={client}
          zone={selected}
          canWrite={canWriteRecords}
          canWriteZone={canWriteZones}
          onSessionExpired={onSessionExpired}
          onEditZone={() => openEditZone(selected)}
          onDeleteZone={() => setDeleteTarget(selected)}
          onZoneRestored={(zone) =>
            setZones((current) =>
              current?.map((item) => (item.id === zone.id ? zone : item)) ?? [zone],
            )
          }
        />
      ) : (
        <div className="neodns-main">
          <PageHeader
            title={t('zones.title')}
            description={t('zones.description', {
              organization: session.organization,
            })}
            actions={
              canWriteZones ? (
                <Button onClick={openCreateZone}>{t('zones.new')}</Button>
              ) : undefined
            }
          />
          <div className="neodns-empty">
            <EmptyState
              title={zones.length === 0 ? t('zones.empty.title') : t('zones.select')}
              description={
                zones.length === 0 ? t('zones.empty.body') : t('zones.select.body')
              }
            />
          </div>
        </div>
      )}

      <ZoneDialog
        open={zoneDialogOpen}
        zone={editingZone}
        warnings={zoneWarnings}
        pending={pending}
        error={zoneFormError}
        onClose={() => setZoneDialogOpen(false)}
        onSubmit={(input) => void submitZone(input)}
      />

      <ConfirmDialog
        open={deleteTarget !== null}
        title={t('zones.delete.title')}
        closeLabel={t('common.close')}
        confirmLabel={t('common.delete')}
        cancelLabel={t('common.cancel')}
        pendingLabel={t('common.loading')}
        pending={pending}
        tone="danger"
        onClose={() => setDeleteTarget(null)}
        onConfirm={() => deleteTarget && void deleteZone(deleteTarget)}
      >
        <p>{t('zones.delete.body')}</p>
        {deleteTarget ? (
          <p className="neodns-record-value">{deleteTarget.name}</p>
        ) : null}
      </ConfirmDialog>
    </AppShell>
  );
}
