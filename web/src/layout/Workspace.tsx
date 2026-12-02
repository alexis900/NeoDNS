import { useEffect, useMemo, useState } from 'react';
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
  IconButton,
  LoadingState,
  MenuItem,
  MoonIcon,
  PageHeader,
  SearchField,
  Sidebar,
  SidebarGroup,
  SidebarItem,
  SunIcon,
  useToast,
} from '@neoui/react';
import type {
  ApiClient,
  Changelog,
  Session,
  SystemInfo,
  Zone,
  ZoneInput,
} from '../api/types.js';
import { ApiRequestError } from '../api/http.js';
import { useI18n } from '../i18n.js';
import { useTheme } from '../theme.js';
import { AccountView } from '../account/AccountView.js';
import { ServicesView } from '../services/ServicesView.js';
import { RecordsView } from '../zones/RecordsView.js';
import { ZoneDialog } from '../zones/ZoneDialog.js';

export function Workspace({
  client,
  session,
  onSessionExpired,
}: {
  client: ApiClient;
  session: Session;
  onSessionExpired: () => void;
}) {
  const { t, locale, setLocale } = useI18n();
  const { resolved: theme, setTheme } = useTheme();
  const { notify } = useToast();
  const [zones, setZones] = useState<Zone[] | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [view, setView] = useState<'zones' | 'account' | 'services'>('zones');
  const [info, setInfo] = useState<SystemInfo | null>(null);
  const [changelog, setChangelog] = useState<Changelog | null>(null);
  const [search, setSearch] = useState('');
  const [zoneDialogOpen, setZoneDialogOpen] = useState(false);
  const [editingZone, setEditingZone] = useState<Zone | null>(null);
  const [zoneFormError, setZoneFormError] = useState<string | null>(null);
  const [pending, setPending] = useState(false);
  const [deleteTarget, setDeleteTarget] = useState<Zone | null>(null);

  const canWriteZones = session.permissions.includes('neodns.zone.write');
  const canWriteRecords = session.permissions.includes('neodns.record.write');
  const canAdmin = session.permissions.includes('neodns.admin');
  const canServices = session.permissions.includes('neodns.services.read');

  useEffect(() => {
    let active = true;
    client
      .listZones()
      .then((result) => {
        if (!active) return;
        setZones(result);
        setSelectedId((current) =>
          current && result.some((zone) => zone.id === current)
            ? current
            : (result[0]?.id ?? null),
        );
      })
      .catch((error: unknown) => {
        if (!active) return;
        if (error instanceof ApiRequestError && error.status === 401) {
          onSessionExpired();
          return;
        }
        setLoadError(t('error.load'));
      });
    return () => {
      active = false;
    };
  }, [client, onSessionExpired, t]);

  const filtered = useMemo(() => {
    const term = search.trim().toLowerCase();
    if (!zones) return [];
    return term ? zones.filter((zone) => zone.name.includes(term)) : zones;
  }, [search, zones]);

  useEffect(() => {
    let active = true;
    client
      .getSystemInfo()
      .then((value) => active && setInfo(value))
      .catch(() => {});
    client
      .getChangelog()
      .then((value) => active && setChangelog(value))
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [client]);

  const selected = zones?.find((zone) => zone.id === selectedId) ?? null;

  function openCreateZone() {
    setEditingZone(null);
    setZoneFormError(null);
    setZoneDialogOpen(true);
  }

  function openEditZone(zone: Zone) {
    setEditingZone(zone);
    setZoneFormError(null);
    setZoneDialogOpen(true);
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
    <Sidebar
      label={t('zones.title')}
      footer={
        canWriteZones ? (
          <Button className="neodns-sidebar__new" onClick={openCreateZone}>
            {t('zones.new')}
          </Button>
        ) : undefined
      }
    >
      <div className="neodns-sidebar__search">
        <SearchField
          label={t('zones.search')}
          value={search}
          onChange={(event) => setSearch(event.target.value)}
        />
      </div>
      <SidebarGroup label={t('zones.title')}>
        {filtered.map((zone) => (
          <SidebarItem
            key={zone.id}
            active={zone.id === selectedId && view === 'zones'}
            onClick={() => {
              setSelectedId(zone.id);
              setView('zones');
            }}
          >
            {zone.name}
          </SidebarItem>
        ))}
      </SidebarGroup>
      <SidebarGroup label={t('account.group')}>
        <SidebarItem
          active={view === 'account'}
          onClick={() => setView('account')}
        >
          {t('account.title')}
        </SidebarItem>
      </SidebarGroup>
      {canServices ? (
        <SidebarGroup label={t('services.group')}>
          <SidebarItem
            active={view === 'services'}
            onClick={() => setView('services')}
          >
            {t('services.title')}
          </SidebarItem>
        </SidebarGroup>
      ) : null}
    </Sidebar>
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
        <div className="neodns-actions">
          {canServices ? (
            <Button
              className="neodns-header__services"
              size="sm"
              variant="secondary"
              onClick={() => setView('services')}
            >
              {t('services.title')}
            </Button>
          ) : null}
          <IconButton
            label={theme === 'dark' ? t('theme.toLight') : t('theme.toDark')}
            variant="tertiary"
            onClick={() => setTheme(theme === 'dark' ? 'light' : 'dark')}
          >
            {theme === 'dark' ? <SunIcon /> : <MoonIcon />}
          </IconButton>
          <span className="neodns-locale neodns-header__locale">
            <Button
              size="sm"
              variant={locale === 'es' ? 'secondary' : 'tertiary'}
              aria-pressed={locale === 'es'}
              onClick={() => setLocale('es')}
            >
              ES
            </Button>
            <Button
              size="sm"
              variant={locale === 'en' ? 'secondary' : 'tertiary'}
              aria-pressed={locale === 'en'}
              onClick={() => setLocale('en')}
            >
              EN
            </Button>
          </span>
        </div>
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
          onSessionExpired={onSessionExpired}
          onEditZone={() => openEditZone(selected)}
          onDeleteZone={() => setDeleteTarget(selected)}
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
