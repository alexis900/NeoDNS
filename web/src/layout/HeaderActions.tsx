import { Button, IconButton, MoonIcon, SunIcon } from '@neoui/react';
import { useI18n } from '../i18n.js';

export function HeaderActions({
  canServices,
  onOpenServices,
  theme,
  onToggleTheme,
}: {
  canServices: boolean;
  onOpenServices: () => void;
  theme: 'light' | 'dark';
  onToggleTheme: () => void;
}) {
  const { t, locale, setLocale } = useI18n();

  return (
    <div className="neodns-actions">
      {canServices ? (
        <Button
          className="neodns-header__services"
          size="sm"
          variant="secondary"
          onClick={onOpenServices}
        >
          {t('services.title')}
        </Button>
      ) : null}
      <IconButton
        label={theme === 'dark' ? t('theme.toLight') : t('theme.toDark')}
        variant="tertiary"
        onClick={onToggleTheme}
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
  );
}
