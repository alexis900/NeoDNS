import { createContext, useContext, useEffect, useMemo, useState, type ReactNode } from 'react';
import { es, type TranslationKey } from './locales/es.js';
import { en } from './locales/en.js';

type Locale = 'es' | 'en';
type Variables = Record<string, string | number>;

type I18nValue = {
  locale: Locale;
  setLocale: (locale: Locale) => void;
  t: (key: TranslationKey | string, variables?: Variables) => string;
};

const catalogs: Record<Locale, Record<string, string>> = { es, en };
const I18nContext = createContext<I18nValue | null>(null);

function interpolate(template: string, variables?: Variables): string {
  if (!variables) return template;
  return template.replace(/\{(\w+)\}/g, (match, name: string) =>
    name in variables ? String(variables[name]) : match,
  );
}

export function I18nProvider({
  children,
  initialLocale = 'es',
}: {
  children: ReactNode;
  initialLocale?: Locale;
}) {
  const [locale, setLocale] = useState<Locale>(initialLocale);

  useEffect(() => {
    document.documentElement.lang = locale;
    window.localStorage.setItem('neodns.locale', locale);
  }, [locale]);

  const value = useMemo<I18nValue>(
    () => ({
      locale,
      setLocale,
      t: (key, variables) =>
        interpolate(catalogs[locale][key] ?? catalogs.es[key] ?? String(key), variables),
    }),
    [locale],
  );

  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
}

export function useI18n(): I18nValue {
  const value = useContext(I18nContext);
  if (!value) throw new Error('useI18n must be used inside I18nProvider');
  return value;
}

export function storedLocale(): Locale {
  if (typeof window === 'undefined') return 'es';
  const stored = window.localStorage.getItem('neodns.locale');
  return stored === 'en' ? 'en' : 'es';
}
