import { useMemo, useState } from 'react';
import {
  Button,
  SearchField,
  Sidebar,
  SidebarGroup,
  SidebarItem,
} from '@neoui/react';
import type { Zone } from '../api/types.js';
import { useI18n } from '../i18n.js';

export function ZoneSidebar({
  zones,
  selectedId,
  view,
  canWriteZones,
  canServices,
  onCreateZone,
  onSelectZone,
  onOpenAccount,
  onOpenServices,
}: {
  zones: Zone[];
  selectedId: string | null;
  view: 'zones' | 'account' | 'services';
  canWriteZones: boolean;
  canServices: boolean;
  onCreateZone: () => void;
  onSelectZone: (zone: Zone) => void;
  onOpenAccount: () => void;
  onOpenServices: () => void;
}) {
  const { t } = useI18n();
  const [search, setSearch] = useState('');

  const filtered = useMemo(() => {
    const term = search.trim().toLowerCase();
    return term ? zones.filter((zone) => zone.name.includes(term)) : zones;
  }, [search, zones]);

  return (
    <Sidebar
      label={t('zones.title')}
      footer={
        canWriteZones ? (
          <Button className="neodns-sidebar__new" onClick={onCreateZone}>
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
            onClick={() => onSelectZone(zone)}
          >
            {zone.name}
          </SidebarItem>
        ))}
      </SidebarGroup>
      <SidebarGroup label={t('account.group')}>
        <SidebarItem active={view === 'account'} onClick={onOpenAccount}>
          {t('account.title')}
        </SidebarItem>
      </SidebarGroup>
      {canServices ? (
        <SidebarGroup label={t('services.group')}>
          <SidebarItem active={view === 'services'} onClick={onOpenServices}>
            {t('services.title')}
          </SidebarItem>
        </SidebarGroup>
      ) : null}
    </Sidebar>
  );
}
