import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { after, before, describe, it } from 'node:test';
import React, { act } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { createRoot } from 'react-dom/client';
import { JSDOM } from 'jsdom';
import { createServer } from 'vite';

const require = createRequire(import.meta.url);
const axe = require('axe-core');

let server;
let LoginScreen;
let ZoneDialog;
let RecordDialog;
let I18nProvider;
let ThemeProvider;
let AccountView;
let Workspace;
let EngineControlCard;
let EngineSettingsCard;
let SettingsHistoryCard;
let RecordHistoryCard;
let ZoneConfigHistoryCard;
let RecordsView;
let ToastProvider;
let es;
let en;

before(async () => {
  server = await createServer({
    configFile: new URL('../vite.config.ts', import.meta.url).pathname,
    root: new URL('..', import.meta.url).pathname,
    server: { middlewareMode: true },
    appType: 'custom',
  });
  ({ LoginScreen } = await server.ssrLoadModule('./src/App.tsx'));
  ({ ZoneDialog } = await server.ssrLoadModule('./src/zones/ZoneDialog.tsx'));
  ({ RecordDialog } = await server.ssrLoadModule('./src/zones/RecordDialog.tsx'));
  ({ I18nProvider } = await server.ssrLoadModule('./src/i18n.tsx'));
  ({ ThemeProvider } = await server.ssrLoadModule('./src/theme.tsx'));
  ({ AccountView } = await server.ssrLoadModule('./src/account/AccountView.tsx'));
  ({ Workspace } = await server.ssrLoadModule('./src/layout/Workspace.tsx'));
  ({ EngineControlCard } = await server.ssrLoadModule('./src/services/EngineControlCard.tsx'));
  ({ EngineSettingsCard } = await server.ssrLoadModule('./src/services/EngineSettingsCard.tsx'));
  ({ SettingsHistoryCard } = await server.ssrLoadModule('./src/services/SettingsHistoryCard.tsx'));
  ({ RecordHistoryCard } = await server.ssrLoadModule('./src/zones/RecordHistoryCard.tsx'));
  ({ ZoneConfigHistoryCard } = await server.ssrLoadModule('./src/zones/ZoneConfigHistoryCard.tsx'));
  ({ RecordsView } = await server.ssrLoadModule('./src/zones/RecordsView.tsx'));
  ({ ToastProvider } = await server.ssrLoadModule('@neoui/react'));
  ({ es } = await server.ssrLoadModule('./src/locales/es.ts'));
  ({ en } = await server.ssrLoadModule('./src/locales/en.ts'));
});

after(async () => {
  await server?.close();
});

function wrap(children) {
  return React.createElement(
    I18nProvider,
    null,
    React.createElement(
      ThemeProvider,
      { initialTheme: 'system' },
      React.createElement(
        ToastProvider,
        { regionLabel: 'Notificaciones', closeLabel: 'Cerrar' },
        children,
      ),
    ),
  );
}

async function accessibility(html) {
  const dom = new JSDOM(`<!doctype html><html lang="es"><body>${html}</body></html>`);
  const results = await axe.run(dom.window.document.body, {
    rules: { 'color-contrast': { enabled: false } },
  });
  return results.violations;
}

describe('locale catalogs', () => {
  it('define the same keys', () => {
    assert.deepEqual(Object.keys(en).sort(), Object.keys(es).sort());
  });
});

describe('login screen', () => {
  it('renders the NeoID call to action', () => {
    const html = renderToStaticMarkup(wrap(React.createElement(LoginScreen)));
    assert.match(html, /Inicia sesión con NeoID/);
    assert.match(html, /Continuar con NeoID/);
  });

  it('has no detectable accessibility violations', async () => {
    const html = renderToStaticMarkup(wrap(React.createElement(LoginScreen)));
    assert.deepEqual(await accessibility(html), []);
  });
});

describe('dialogs', () => {
  it('renders the zone editor with labelled fields', () => {
    const html = renderToStaticMarkup(
      wrap(
        React.createElement(ZoneDialog, {
          open: true,
          zone: null,
          pending: false,
          error: null,
          onClose: () => {},
          onSubmit: () => {},
        }),
      ),
    );
    assert.match(html, /Nueva zona/);
    assert.match(html, /Nombre absoluto/);
    assert.match(html, /SOA y NS de la zona/);
  });

  it('renders glue warnings in the zone editor', () => {
    const html = renderToStaticMarkup(
      wrap(
        React.createElement(ZoneDialog, {
          open: true,
          zone,
          warnings: [
            {
              code: 'ns_no_glue',
              subject: 'ns1.homelab.arpa',
              message: 'NS without glue',
            },
          ],
          pending: false,
          error: null,
          onClose: () => {},
          onSubmit: () => {},
        }),
      ),
    );
    assert.match(html, /Avisos de glue y delegación/);
    assert.match(html, /ns1\.homelab\.arpa/);
  });

  it('renders SRV fields only for SRV', () => {
    const a = renderToStaticMarkup(
      wrap(
        React.createElement(RecordDialog, {
          open: true,
          record: null,
          types: [
            {
              code: 'A',
              description: 'IPv4',
              uses_priority: false,
              uses_weight: false,
              uses_port: false,
              enabled: true,
            },
            {
              code: 'SRV',
              description: 'Service',
              uses_priority: true,
              uses_weight: true,
              uses_port: true,
              enabled: true,
            },
          ],
          pending: false,
          error: null,
          onClose: () => {},
          onSubmit: () => {},
        }),
      ),
    );
    assert.doesNotMatch(a, /Peso/);
    const srv = renderToStaticMarkup(
      wrap(
        React.createElement(RecordDialog, {
          open: true,
          record: {
            id: '1',
            zone_id: 'z',
            name: '_http._tcp',
            type: 'SRV',
            ttl: null,
            value: 'host.example',
            priority: 0,
            weight: 5,
            port: 443,
            created_at: '',
            updated_at: '',
          },
          types: [
            {
              code: 'A',
              description: 'IPv4',
              uses_priority: false,
              uses_weight: false,
              uses_port: false,
              enabled: true,
            },
            {
              code: 'SRV',
              description: 'Service',
              uses_priority: true,
              uses_weight: true,
              uses_port: true,
              enabled: true,
            },
          ],
          pending: false,
          error: null,
          onClose: () => {},
          onSubmit: () => {},
        }),
      ),
    );
    assert.match(srv, /Peso/);
    assert.match(srv, /Puerto/);
  });
});

describe('account theme', () => {
  it('offers light, dark and system themes', () => {
    const html = renderToStaticMarkup(
      wrap(
        React.createElement(AccountView, {
          session: {
            subject_id: 'sub',
            display_name: 'Tester',
            email: 'tester@example',
            organization: 'homelab',
            permissions: [],
            aal: 1,
            amr: [],
            expires_at: '2026-12-02T00:00:00Z',
          },
          info: null,
          changelog: null,
          onLogout: () => {},
        }),
      ),
    );
    assert.match(html, /Tema/);
    assert.match(html, /value="dark"[^>]*>Oscuro</);
    assert.match(html, /value="system"[^>]*>Sistema</);
  });
});

function fakeClient({
  zones = [],
  systemInfo = { name: 'NeoDNS', version: '0.2.15', issuer: 'https://neoid.example' },
  changelog = { version: '0.2.15', markdown: '# Novedades' },
} = {}) {
  return {
    listZones: async () => zones,
    getSystemInfo: async () => systemInfo,
    getChangelog: async () => changelog,
    listRecordTypes: async () => [],
    listRecords: async () => [],
    logout: async () => null,
    createZone: async () => {
      throw new Error('not implemented');
    },
    updateZone: async () => {
      throw new Error('not implemented');
    },
    deleteZone: async () => {
      throw new Error('not implemented');
    },
  };
}

const session = {
  authenticated: true,
  subject_id: 'sub-1',
  organization_id: 'org-1',
  organization: 'homelab',
  display_name: 'Tester',
  email: 'tester@example',
  permissions: ['neodns.zone.write', 'neodns.record.write', 'neodns.services.read'],
  aal: 1,
  amr: ['pwd'],
  expires_at: '2026-12-02T00:00:00Z',
};

const zone = {
  id: 'zone-1',
  name: 'homelab.arpa',
  description: 'Zona del homelab',
  default_ttl: 3600,
  enabled: true,
  primary_ns: null,
  admin_email: null,
  soa_refresh: null,
  soa_retry: null,
  soa_expire: null,
  soa_minimum: null,
  ns: null,
  organization: 'homelab',
  created_at: '',
  updated_at: '',
};

describe('workspace', () => {
  it('renders the shell and loading state server-side', () => {
    const html = renderToStaticMarkup(
      wrap(
        React.createElement(Workspace, {
          client: fakeClient({ zones: [zone] }),
          session,
          onSessionExpired: () => {},
        }),
      ),
    );
    assert.match(html, /NeoDNS/);
    assert.match(html, /homelab/);
    assert.match(html, /Mi cuenta/);
    assert.match(html, /Cargando/);
  });

  it('loads zones from the API client after mounting', async () => {
    const dom = new JSDOM('<!doctype html><html lang="es"><body><div id="root"></div></body></html>', {
      url: 'https://neodns.example/',
    });
    const previous = {
      window: globalThis.window,
      document: globalThis.document,
      navigator: globalThis.navigator,
    };
    globalThis.window = dom.window;
    globalThis.document = dom.window.document;
    Object.defineProperty(globalThis, 'navigator', {
      value: dom.window.navigator,
      configurable: true,
      writable: true,
    });
    globalThis.IS_REACT_ACT_ENVIRONMENT = true;

    const container = dom.window.document.getElementById('root');
    const root = createRoot(container);
    try {
      await act(async () => {
        root.render(
          wrap(
            React.createElement(Workspace, {
              client: fakeClient({ zones: [zone] }),
              session,
              onSessionExpired: () => {},
            }),
          ),
        );
        await new Promise((resolve) => setTimeout(resolve, 0));
      });

      const html = container.innerHTML;
      assert.match(html, /homelab\.arpa/);
      assert.match(html, /Buscar/);
      assert.match(html, /Zona del homelab|Registros/);
    } finally {
      await act(async () => root.unmount());
      dom.window.close();
      globalThis.window = previous.window;
      globalThis.document = previous.document;
      Object.defineProperty(globalThis, 'navigator', {
        value: previous.navigator,
        configurable: true,
        writable: true,
      });
      globalThis.IS_REACT_ACT_ENVIRONMENT = false;
    }
  });
});


function withDom(callback) {
  const dom = new JSDOM('<!doctype html><html lang="es"><body><div id="root"></div></body></html>', {
    url: 'https://neodns.example/',
  });
  if (dom.window.HTMLDialogElement) {
    dom.window.HTMLDialogElement.prototype.showModal ??= function showModal() {
      this.setAttribute('open', '');
    };
    dom.window.HTMLDialogElement.prototype.close ??= function close() {
      this.removeAttribute('open');
    };
  }
  const previous = {
    window: globalThis.window,
    document: globalThis.document,
    navigator: globalThis.navigator,
  };
  globalThis.window = dom.window;
  globalThis.document = dom.window.document;
  Object.defineProperty(globalThis, 'navigator', {
    value: dom.window.navigator,
    configurable: true,
    writable: true,
  });
  globalThis.IS_REACT_ACT_ENVIRONMENT = true;
  return callback(dom).finally(() => {
    dom.window.close();
    globalThis.window = previous.window;
    globalThis.document = previous.document;
    Object.defineProperty(globalThis, 'navigator', {
      value: previous.navigator,
      configurable: true,
      writable: true,
    });
    globalThis.IS_REACT_ACT_ENVIRONMENT = false;
  });
}

describe('control plane frontend', () => {
  it('renders live engine status, serials and commands', async () => {
    await withDom(async (dom) => {
      const client = {
        getEngineStatus: async () => ({
          engine: 'bind',
          agent_version: '0.4.0',
          last_seen_at: '2026-12-03T10:00:00Z',
          status_updated_at: '2026-12-03T10:00:00Z',
          version: 'BIND 9.20.0',
          raw: 'server is up and running',
          uptime_seconds: 93784,
          last_reload_at: '2026-12-03T09:00:00Z',
          frozen: false,
          freeze_reason: null,
          frozen_at: null,
          zones: [
            {
              name: 'homelab.arpa',
              desired_serial: 10,
              served_serial: 10,
              in_sync: true,
            },
          ],
        }),
        listCommands: async () => [
          {
            id: 'cmd-1',
            kind: 'reload',
            state: 'done',
            created_at: '2026-12-03T10:00:00Z',
            claimed_at: null,
            completed_at: null,
            result: 'reload requested',
          },
        ],
      };
      const container = dom.window.document.getElementById('root');
      const root = createRoot(container);
      try {
        await act(async () => {
          root.render(
            wrap(
              React.createElement(EngineControlCard, {
                client,
                permissions: ['neodns.publication.read', 'neodns.publication.control'],
                onSessionExpired: () => {},
              }),
            ),
          );
          await new Promise((resolve) => setTimeout(resolve, 0));
        });
        const html = container.innerHTML;
        assert.match(html, /Estado real del motor/);
        assert.match(html, /1 \/ 1/);
        assert.match(html, /reload requested/);
        assert.match(html, /Recargar todo/);
      } finally {
        await act(async () => root.unmount());
      }
    });
  });

  it('renders record history with the diff of each revision', async () => {
    await withDom(async (dom) => {
      const client = {
        listRecordHistory: async () => [
          {
            id: 2,
            record_id: 'rec-1',
            revision: 2,
            action: 'updated',
            record: {
              id: 'rec-1',
              zone_id: 'zone-1',
              name: 'www',
              type: 'A',
              ttl: null,
              value: '192.0.2.2',
              priority: null,
              weight: null,
              port: null,
              created_at: '',
              updated_at: '',
            },
            actor_email: 'tester@example',
            occurred_at: '2026-12-03T10:00:00Z',
            changes: [
              { field: 'value', before: '192.0.2.1', after: '192.0.2.2' },
            ],
          },
        ],
      };
      const container = dom.window.document.getElementById('root');
      const root = createRoot(container);
      try {
        await act(async () => {
          root.render(
            wrap(
              React.createElement(RecordHistoryCard, {
                client,
                zone,
                canWrite: true,
                onSessionExpired: () => {},
                onRestored: () => {},
              }),
            ),
          );
          await new Promise((resolve) => setTimeout(resolve, 0));
        });
        const html = container.innerHTML;
        assert.match(html, /Historial de cambios/);
        assert.match(html, /Actualizado/);
        assert.match(html, /192\.0\.2\.1/);
        assert.match(html, /192\.0\.2\.2/);
        assert.match(html, /Restaurar/);
      } finally {
        await act(async () => root.unmount());
      }
    });
  });
});


describe('settings preview', () => {
  it('renders the diff returned by the preview endpoint', async () => {
    await withDom(async (dom) => {
      const client = {
        getDnsSettings: async () => ({
          engine: 'bind',
          forwarders: [],
          recursion: false,
          dnssec_validation: true,
          listen_addresses: [],
          allow_transfer: [],
          allow_query: ['any'],
          listen_on_v6: false,
          port: 53,
          bind_options: {
            options: {},
            security: {},
            logging: {},
            statistics: {},
            dnssec: {},
            views: {},
          },
          updated_at: null,
        }),
        getDnsSettingsCapabilities: async () => ({
          source: 'agent',
          agent_version: '0.6.0',
          engine_version: 'BIND 9.20.30',
          settings_schema_version: 1,
          sections: ['options', 'security', 'logging', 'statistics', 'dnssec', 'views'],
        }),
        previewDnsSettings: async () => ({
          changed: true,
          settings: {
            engine: 'bind',
            forwarders: ['192.0.2.53'],
            recursion: true,
            dnssec_validation: true,
            listen_addresses: [],
            allow_transfer: [],
            allow_query: ['any'],
            listen_on_v6: false,
            port: 53,
            bind_options: {
              options: {},
              security: {},
              logging: {},
              statistics: {},
              dnssec: {},
              views: {},
            },
            updated_at: null,
          },
          zones: [{ id: 'zone-1', name: 'homelab.arpa', records: 2, sha256: 'a'.repeat(64) }],
          named_conf: 'options { recursion yes; };',
          current_named_conf: 'options { recursion no; };',
          diff: [
            { kind: 'equal', text: 'options {' },
            { kind: 'removed', text: '    recursion no;' },
            { kind: 'added', text: '    recursion yes;' },
          ],
          checks: [
            { name: 'bind_paths', status: 'ok', detail: 'rutas válidas' },
            { name: 'named_checkconf', status: 'warning', detail: 'pendiente' },
          ],
        }),
      };
      const container = dom.window.document.getElementById('root');
      const root = createRoot(container);
      try {
        await act(async () => {
          root.render(
            wrap(
              React.createElement(EngineSettingsCard, {
                client,
                permissions: ['neodns.settings.read'],
                onSessionExpired: () => {},
              }),
            ),
          );
          await new Promise((resolve) => setTimeout(resolve, 0));
        });
        assert.match(container.innerHTML, /ACL de consulta/);
        assert.match(container.innerHTML, /Puerto/);
        assert.match(container.innerHTML, /BIND 9\.20\.30/);
        assert.match(container.innerHTML, /Esquema de configuración/);
        const button = [...container.querySelectorAll('button')].find((item) =>
          item.textContent?.includes('Previsualizar'),
        );
        assert.ok(button, 'preview button');
        await act(async () => {
          button.click();
          await new Promise((resolve) => setTimeout(resolve, 0));
        });
        const html = container.innerHTML;
        assert.match(html, /Plan de publicación/);
        assert.match(html, /Cambios pendientes/);
        assert.match(html, /recursion yes/);
        assert.match(html, /1 zonas y 2 registros/);
      } finally {
        await act(async () => root.unmount());
      }
    });
  });

  it('disables the form when the agent does not support the settings schema', async () => {
    await withDom(async (dom) => {
      const client = {
        getDnsSettings: async () => ({
          engine: 'bind',
          forwarders: [],
          recursion: false,
          dnssec_validation: true,
          listen_addresses: [],
          allow_transfer: [],
          allow_query: ['any'],
          listen_on_v6: false,
          port: 53,
          bind_options: {
            options: {},
            security: {},
            logging: {},
            statistics: {},
            dnssec: {},
            views: {},
          },
          updated_at: null,
        }),
        getDnsSettingsCapabilities: async () => ({
          source: 'agent',
          agent_version: '0.5.0',
          engine_version: 'BIND 9.20.30',
          settings_schema_version: 0,
          sections: [],
        }),
      };
      const container = dom.window.document.getElementById('root');
      const root = createRoot(container);
      try {
        await act(async () => {
          root.render(
            wrap(
              React.createElement(EngineSettingsCard, {
                client,
                permissions: ['neodns.settings.read'],
                onSessionExpired: () => {},
              }),
            ),
          );
          await new Promise((resolve) => setTimeout(resolve, 0));
        });
        const html = container.innerHTML;
        assert.match(html, /no soporta el esquema actual/);
        const save = [...container.querySelectorAll('button')].find((item) =>
          item.textContent?.includes('Guardar configuración'),
        );
        assert.ok(save && save.disabled, 'save button disabled');
        const input = container.querySelector('input');
        assert.ok(input && input.disabled, 'settings input disabled');
      } finally {
        await act(async () => root.unmount());
      }
    });
  });
});


describe('zone enabled state', () => {
  it('does not mark a zone as disabled when the field is absent', () => {
    const legacyZone = { ...zone };
    delete legacyZone.enabled;
    const html = renderToStaticMarkup(
      wrap(
        React.createElement(RecordsView, {
          client: fakeClient(),
          zone: legacyZone,
          canWrite: true,
          canWriteZone: true,
          onSessionExpired: () => {},
          onEditZone: () => {},
          onDeleteZone: () => {},
        }),
      ),
    );
    assert.doesNotMatch(html, /Zona desactivada/);
  });

  it('offers a reactivation action for a disabled zone', () => {
    const html = renderToStaticMarkup(
      wrap(
        React.createElement(RecordsView, {
          client: fakeClient(),
          zone: { ...zone, enabled: false },
          canWrite: true,
          canWriteZone: true,
          onSessionExpired: () => {},
          onEditZone: () => {},
          onDeleteZone: () => {},
        }),
      ),
    );
    assert.match(html, /Zona desactivada/);
    assert.match(html, /Reactivar zona/);
  });

  it('keeps zone editing disabled without zone.write', () => {
    const html = renderToStaticMarkup(
      wrap(
        React.createElement(RecordsView, {
          client: fakeClient(),
          zone: { ...zone, enabled: false },
          canWrite: true,
          canWriteZone: false,
          onSessionExpired: () => {},
          onEditZone: () => {},
          onDeleteZone: () => {},
        }),
      ),
    );
    assert.match(html, /Reactivar zona/);
    assert.match(html, /disabled/);
  });
});

describe('settings history', () => {
  it('lists revisions and restores one after showing the diff', async () => {
    await withDom(async (dom) => {
      const restored = [];
      const client = {
        listDnsSettingsRevisions: async () => [
          {
            id: 2,
            engine: 'bind',
            action: 'updated',
            restored_from: null,
            config_hash: 'b'.repeat(64),
            actor_id: null,
            actor_email: 'admin@example.com',
            created_at: '2026-12-15T10:00:00Z',
          },
          {
            id: 1,
            engine: 'bind',
            action: 'created',
            restored_from: null,
            config_hash: 'a'.repeat(64),
            actor_id: null,
            actor_email: 'admin@example.com',
            created_at: '2026-12-15T09:00:00Z',
          },
        ],
        getDnsSettingsRevision: async (id) => ({
          id,
          engine: 'bind',
          action: 'created',
          restored_from: null,
          config_hash: 'a'.repeat(64),
          actor_id: null,
          actor_email: 'admin@example.com',
          created_at: '2026-12-15T09:00:00Z',
          config: {
            engine: 'bind',
            forwarders: [],
            recursion: true,
            dnssec_validation: true,
            listen_addresses: [],
            allow_transfer: [],
            allow_query: ['192.0.2.0/24'],
            listen_on_v6: true,
            port: 5353,
            updated_at: null,
          },
          changes: [
            { field: 'allow_query', before: ['any'], after: ['192.0.2.0/24'] },
          ],
        }),
        restoreDnsSettingsRevision: async (id) => {
          restored.push(id);
          return {
            engine: 'bind',
            forwarders: [],
            recursion: true,
            dnssec_validation: true,
            listen_addresses: [],
            allow_transfer: [],
            allow_query: ['192.0.2.0/24'],
            listen_on_v6: true,
            port: 5353,
            updated_at: null,
          };
        },
      };
      const container = dom.window.document.getElementById('root');
      const root = createRoot(container);
      try {
        await act(async () => {
          root.render(
            wrap(
              React.createElement(SettingsHistoryCard, {
                client,
                canWrite: true,
                onSessionExpired: () => {},
                onRestored: (settings) => restored.push(settings),
              }),
            ),
          );
          await new Promise((resolve) => setTimeout(resolve, 0));
        });
        assert.match(container.innerHTML, /Historial de configuración/);
        assert.match(container.innerHTML, /Actualizada/);
        assert.match(container.innerHTML, /Ver diff/);
        const view = [...container.querySelectorAll('button')].find((item) =>
          item.textContent?.includes('Ver diff'),
        );
        assert.ok(view, 'view diff button');
        await act(async () => {
          view.click();
          await new Promise((resolve) => setTimeout(resolve, 0));
        });
        assert.match(container.innerHTML, /allow_query/);
        assert.match(container.innerHTML, /192\.0\.2\.0\/24/);
        const detailDialog = container.querySelector('dialog[open]');
        assert.ok(detailDialog, 'diff dialog');
        const restore = [...detailDialog.querySelectorAll('button')].find((item) =>
          item.textContent?.includes('Restaurar'),
        );
        assert.ok(restore, 'restore button');
        await act(async () => {
          restore.click();
          await new Promise((resolve) => setTimeout(resolve, 10));
        });
        const openDialog = container.querySelector('dialog[open]');
        assert.ok(openDialog, 'restore confirmation dialog');
        const confirm = [...openDialog.querySelectorAll('button')].find((item) =>
          item.textContent?.includes('Restaurar'),
        );
        assert.ok(confirm, 'restore confirmation button');
        await act(async () => {
          confirm.click();
          await new Promise((resolve) => setTimeout(resolve, 10));
        });
        assert.deepEqual(restored[0], 2);
        assert.ok(restored[1], 'settings callback');
      } finally {
        await act(async () => root.unmount());
      }
    });
  });
});

describe('zone config history', () => {
  it('renders configuration changes and restores a revision', async () => {
    await withDom(async (dom) => {
      const restored = [];
      const client = {
        listZoneConfigHistory: async () => [
          {
            id: 2,
            zone_id: 'zone-1',
            action: 'updated',
            restored_from: null,
            config_hash: 'b'.repeat(64),
            actor_id: null,
            actor_email: 'admin@example.com',
            created_at: '2026-12-16T10:00:00Z',
            changes: [
              { field: 'primary_ns', before: null, after: 'ns1.homelab.arpa' },
            ],
          },
        ],
        restoreZoneConfig: async (zoneId, revisionId) => {
          restored.push([zoneId, revisionId]);
          return { ...zone, primary_ns: 'ns1.homelab.arpa' };
        },
      };
      const container = dom.window.document.getElementById('root');
      const root = createRoot(container);
      try {
        await act(async () => {
          root.render(
            wrap(
              React.createElement(ZoneConfigHistoryCard, {
                client,
                zone,
                canWrite: true,
                onSessionExpired: () => {},
                onRestored: (next) => restored.push(next),
              }),
            ),
          );
          await new Promise((resolve) => setTimeout(resolve, 0));
        });
        assert.match(container.innerHTML, /Historial de configuración de la zona/);
        assert.match(container.innerHTML, /primary_ns/);
        assert.match(container.innerHTML, /ns1\.homelab\.arpa/);
        const open = [...container.querySelectorAll('button')].find((item) =>
          item.textContent?.includes('Restaurar'),
        );
        assert.ok(open, 'restore button');
        await act(async () => {
          open.click();
          await new Promise((resolve) => setTimeout(resolve, 10));
        });
        const dialog = container.querySelector('dialog[open]');
        assert.ok(dialog, 'confirmation dialog');
        const confirm = [...dialog.querySelectorAll('button')].find((item) =>
          item.textContent?.includes('Restaurar'),
        );
        assert.ok(confirm, 'confirm restore button');
        await act(async () => {
          confirm.click();
          await new Promise((resolve) => setTimeout(resolve, 10));
        });
        assert.deepEqual(restored[0], ['zone-1', 2]);
        assert.ok(restored[1], 'onRestored callback');
      } finally {
        await act(async () => root.unmount());
      }
    });
  });
});
