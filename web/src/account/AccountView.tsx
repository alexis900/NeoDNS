import {
  Button,
  PageHeader,
  ProfileSummary,
  ReleaseNotes,
  SelectField,
} from '@neoui/react';
import type { Changelog, Session, SystemInfo } from '../api/types.js';
import { useI18n } from '../i18n.js';
import { useTheme, type Theme } from '../theme.js';

export function AccountView({
  session,
  info,
  changelog,
  onLogout,
}: {
  session: Session;
  info: SystemInfo | null;
  changelog: Changelog | null;
  onLogout: () => void;
}) {
  const { t, locale } = useI18n();
  const { theme, setTheme } = useTheme();
  const issuer = info?.issuer?.replace(/\/+$/, '');
  const neoIdUrl = issuer ? `${issuer}/app/` : null;
  const displayName = session.display_name ?? session.email ?? session.subject_id;
  const expires = new Date(session.expires_at).toLocaleString(locale);
  const methods = session.amr.length > 0 ? session.amr.join(', ') : t('account.none');

  return (
    <div className="neodns-main">
      <PageHeader
        title={t('account.title')}
        description={t('account.description')}
        actions={
          <div className="neodns-actions">
            <Button
              variant="secondary"
              disabled={!neoIdUrl}
              onClick={() => {
                if (neoIdUrl) {
                  window.open(neoIdUrl, '_blank', 'noopener,noreferrer');
                }
              }}
            >
              {t('account.neoid')}
            </Button>
            <Button variant="tertiary" onClick={onLogout}>
              {t('logout')}
            </Button>
          </div>
        }
      />

      <ProfileSummary
        details={[
          { term: t('account.identity'), description: displayName },
          { term: t('account.email'), description: session.email ?? t('account.none') },
          { term: t('account.organization'), description: session.organization },
          {
            term: t('account.subject'),
            description: <code className="neodns-account__subject">{session.subject_id}</code>,
          },
          { term: t('account.aal'), description: `AAL ${session.aal}` },
          { term: t('account.amr'), description: methods },
          { term: t('account.expires'), description: expires },
          {
            term: t('account.version'),
            description: info ? `${info.name} ${info.version}` : t('account.none'),
          },
        ]}
        permissionsLabel={t('account.permissions')}
        permissions={session.permissions}
        permissionsEmptyLabel={t('account.none')}
        notice={t('account.manage')}
      />

      <div className="neodns-theme">
        <SelectField
          label={t('theme.label')}
          value={theme}
          onChange={(event) => setTheme(event.currentTarget.value as Theme)}
        >
          <option value="system">{t('theme.system')}</option>
          <option value="light">{t('theme.light')}</option>
          <option value="dark">{t('theme.dark')}</option>
        </SelectField>
      </div>

      <ReleaseNotes
        title={t('account.changelog', {
          version: changelog?.version ?? info?.version ?? '',
        })}
        markdown={changelog?.markdown ?? t('account.changelog.empty')}
      />
    </div>
  );
}
