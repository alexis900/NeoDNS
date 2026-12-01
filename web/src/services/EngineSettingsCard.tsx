import { useEffect, useState } from 'react';
import {
  Alert,
  Button,
  Card,
  FormActions,
  Stack,
  Switch,
  TextField,
  useToast,
} from '@neoui/react';
import type { ApiClient, DnsSettings, DnsSettingsInput } from '../api/types.js';
import { ApiRequestError } from '../api/http.js';
import { useI18n } from '../i18n.js';

function parseList(value: string): string[] {
  return value
    .split(/[\s,]+/)
    .map((item) => item.trim())
    .filter(Boolean);
}

function formatList(values: string[]): string {
  return values.join(', ');
}

export function EngineSettingsCard({
  client,
  onSessionExpired,
}: {
  client: ApiClient;
  onSessionExpired: () => void;
}) {
  const { t } = useI18n();
  const { notify } = useToast();
  const [settings, setSettings] = useState<DnsSettings | null>(null);
  const [forwarders, setForwarders] = useState('');
  const [listenAddresses, setListenAddresses] = useState('');
  const [allowTransfer, setAllowTransfer] = useState('');
  const [recursion, setRecursion] = useState(false);
  const [dnssec, setDnssec] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  function apply(next: DnsSettings) {
    setSettings(next);
    setForwarders(formatList(next.forwarders));
    setListenAddresses(formatList(next.listen_addresses));
    setAllowTransfer(formatList(next.allow_transfer));
    setRecursion(next.recursion);
    setDnssec(next.dnssec_validation);
  }

  useEffect(() => {
    let active = true;
    client
      .getDnsSettings()
      .then((next) => active && apply(next))
      .catch((cause: unknown) => {
        if (!active) return;
        if (cause instanceof ApiRequestError && cause.status === 401) {
          onSessionExpired();
          return;
        }
        if (cause instanceof ApiRequestError && cause.status === 403) return;
        setError(t('settings.error'));
      });
    return () => {
      active = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [client]);

  async function save() {
    setSaving(true);
    setError(null);
    const input: DnsSettingsInput = {
      forwarders: parseList(forwarders),
      recursion,
      dnssec_validation: dnssec,
      listen_addresses: parseList(listenAddresses),
      allow_transfer: parseList(allowTransfer),
    };
    try {
      apply(await client.updateDnsSettings(input));
      notify({ tone: 'success', title: t('settings.saved') });
    } catch (cause) {
      if (cause instanceof ApiRequestError && cause.status === 401) {
        onSessionExpired();
        return;
      }
      setError(
        cause instanceof ApiRequestError && cause.status === 403
          ? t('common.permissionDenied')
          : t('settings.error'),
      );
    } finally {
      setSaving(false);
    }
  }

  if (!settings && !error) return null;

  return (
    <Card>
      <Stack gap={3}>
        <h2 className="neodns-account__heading">{t('settings.title')}</h2>
        <p className="neodns-account__note">{t('settings.description')}</p>
        {error ? <Alert tone="error">{error}</Alert> : null}
        <TextField
          label={t('settings.forwarders')}
          hint={t('settings.forwardersHint')}
          placeholder="8.8.8.8, 1.1.1.1"
          value={forwarders}
          onChange={(event) => setForwarders(event.target.value)}
        />
        <Switch
          label={t('settings.recursion')}
          hint={t('settings.recursionHint')}
          checked={recursion}
          onCheckedChange={setRecursion}
        />
        <Switch
          label={t('settings.dnssec')}
          hint={t('settings.dnssecHint')}
          checked={dnssec}
          onCheckedChange={setDnssec}
        />
        <TextField
          label={t('settings.listen')}
          hint={t('settings.listenHint')}
          placeholder="192.0.2.53"
          value={listenAddresses}
          onChange={(event) => setListenAddresses(event.target.value)}
        />
        <TextField
          label={t('settings.transfer')}
          hint={t('settings.transferHint')}
          placeholder="10.0.0.0/8"
          value={allowTransfer}
          onChange={(event) => setAllowTransfer(event.target.value)}
        />
        <FormActions>
          <Button loading={saving} onClick={() => void save()} disabled={!settings}>
            {t('settings.save')}
          </Button>
        </FormActions>
      </Stack>
    </Card>
  );
}
