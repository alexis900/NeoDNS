import { useEffect, useState, type ReactNode } from 'react';
import { Button, Card, LoadingState, Stack, ToastProvider } from '@neoui/react';
import type { ApiClient, Session } from './api/types.js';
import { I18nProvider, useI18n, storedLocale } from './i18n.js';
import { ThemeProvider, storedTheme } from './theme.js';
import { Workspace } from './layout/Workspace.js';

export function LoginScreen() {
  const { t, locale, setLocale } = useI18n();
  return (
    <main className="neodns-login">
      <Card className="neodns-login__card">
        <div className="neodns-brand">
          <span className="neodns-brand__mark" aria-hidden="true">
            N
          </span>
          <span>{t('app.name')}</span>
        </div>
        <div className="neodns-login__header">
          <h1>{t('login.title')}</h1>
          <p>{t('login.body')}</p>
        </div>
        <Stack>
          <Button onClick={() => window.location.assign('/v1/auth/login')}>
            {t('login.action')}
          </Button>
        </Stack>
        <div className="neodns-login__footer">
          <span>{t('login.hint')}</span>
          <span className="neodns-locale">
            <Button
              size="sm"
              variant={locale === 'es' ? 'secondary' : 'tertiary'}
              onClick={() => setLocale('es')}
              aria-pressed={locale === 'es'}
            >
              ES
            </Button>
            <Button
              size="sm"
              variant={locale === 'en' ? 'secondary' : 'tertiary'}
              onClick={() => setLocale('en')}
              aria-pressed={locale === 'en'}
            >
              EN
            </Button>
          </span>
        </div>
      </Card>
    </main>
  );
}

function SessionGate({ client }: { client: ApiClient }) {
  const { t } = useI18n();
  const [session, setSession] = useState<Session | null | undefined>(undefined);

  useEffect(() => {
    let active = true;
    client
      .getSession()
      .then((value) => active && setSession(value))
      .catch(() => active && setSession(null));
    return () => {
      active = false;
    };
  }, [client]);

  if (session === undefined) {
    return (
      <main className="neodns-login">
        <LoadingState label={t('common.loading')} />
      </main>
    );
  }
  if (session === null) return <LoginScreen />;
  return (
    <Workspace
      client={client}
      session={session}
      onSessionExpired={() => setSession(null)}
    />
  );
}

function Notifications({ children }: { children: ReactNode }) {
  const { t } = useI18n();
  return (
    <ToastProvider
      regionLabel={t('notifications.region')}
      closeLabel={t('notifications.close')}
    >
      {children}
    </ToastProvider>
  );
}

export function App({ client }: { client: ApiClient }) {
  return (
    <I18nProvider initialLocale={storedLocale()}>
      <ThemeProvider initialTheme={storedTheme()}>
        <Notifications>
          <SessionGate client={client} />
        </Notifications>
      </ThemeProvider>
    </I18nProvider>
  );
}
