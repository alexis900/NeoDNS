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
