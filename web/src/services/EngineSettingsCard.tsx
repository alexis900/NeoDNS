import { useEffect, useState } from 'react';
import {
  Alert,
  Badge,
  Button,
  Card,
  DescriptionList,
  FormActions,
  Stack,
  Switch,
  TextField,
  useToast,
} from '@neoui/react';
import type {
  AgentCommand,
  ApiClient,
  BindOptions,
  DnsSettings,
  DnsSettingsInput,
  Preview,
  SettingsCapabilities,
} from '../api/types.js';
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

function emptyBindOptions(): BindOptions {
  return {
    options: {},
    security: {},
    logging: {},
    statistics: {},
    dnssec: {},
    views: {},
  };
}

export function EngineSettingsCard({
  client,
  permissions,
  onSessionExpired,
}: {
  client: ApiClient;
  permissions: string[];
  onSessionExpired: () => void;
}) {
  const { t } = useI18n();
  const { notify } = useToast();
  const [settings, setSettings] = useState<DnsSettings | null>(null);
  const [forwarders, setForwarders] = useState('');
  const [listenAddresses, setListenAddresses] = useState('');
  const [allowTransfer, setAllowTransfer] = useState('');
  const [allowQuery, setAllowQuery] = useState('');
  const [listenOnV6, setListenOnV6] = useState(false);
  const [port, setPort] = useState('53');
  const [bindOptions, setBindOptions] = useState<BindOptions>(emptyBindOptions);
  const [capabilities, setCapabilities] = useState<SettingsCapabilities | null>(null);
  const [recursion, setRecursion] = useState(false);
  const [dnssec, setDnssec] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [preview, setPreview] = useState<Preview | null>(null);
  const [previewing, setPreviewing] = useState(false);
  const [validating, setValidating] = useState(false);
  const [validation, setValidation] = useState<AgentCommand | null>(null);
  const [previewError, setPreviewError] = useState<string | null>(null);
  const canControl = permissions.includes('neodns.publication.control');

  function apply(next: DnsSettings) {
    setSettings(next);
    setForwarders(formatList(next.forwarders));
    setListenAddresses(formatList(next.listen_addresses));
    setAllowTransfer(formatList(next.allow_transfer));
    setAllowQuery(formatList(next.allow_query ?? ['any']));
    setListenOnV6(next.listen_on_v6 ?? false);
    setPort(String(next.port ?? 53));
    setBindOptions(next.bind_options ?? emptyBindOptions());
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

  useEffect(() => {
    let active = true;
    client
      .getDnsSettingsCapabilities()
      .then((next) => active && setCapabilities(next))
      .catch((cause: unknown) => {
        if (!active) return;
        if (cause instanceof ApiRequestError && cause.status === 401) {
          onSessionExpired();
        }
      });
    return () => {
      active = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [client]);

  const schemaSupported =
    capabilities === null || capabilities.settings_schema_version >= 1;

  function currentInput(): DnsSettingsInput {
    return {
      forwarders: parseList(forwarders),
      recursion,
      dnssec_validation: dnssec,
      listen_addresses: parseList(listenAddresses),
      allow_transfer: parseList(allowTransfer),
      allow_query: parseList(allowQuery),
      listen_on_v6: listenOnV6,
      port: Number.parseInt(port, 10) || 0,
      bind_options: bindOptions,
    };
  }

  async function save() {
    setSaving(true);
    setError(null);
    const input = currentInput();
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

  async function requestPreview(validateWithAgent: boolean) {
    if (validateWithAgent) setValidating(true);
    else setPreviewing(true);
    setPreviewError(null);
    setValidation(null);
    try {
      const next = await client.previewDnsSettings(currentInput(), {
        validate_with_agent: validateWithAgent,
      });
      setPreview(next);
      if (next.validation_command_id) {
        let command = await client.getCommand(next.validation_command_id);
        for (let attempt = 0; attempt < 20 && ['pending', 'running'].includes(command.state); attempt += 1) {
          await new Promise((resolve) => setTimeout(resolve, 1_500));
          command = await client.getCommand(next.validation_command_id);
        }
        setValidation(command);
      }
    } catch (cause) {
      if (cause instanceof ApiRequestError && cause.status === 401) {
        onSessionExpired();
        return;
      }
      setPreviewError(
        cause instanceof ApiRequestError && cause.status === 403
          ? t('common.permissionDenied')
          : t('settings.previewError'),
      );
    } finally {
      setPreviewing(false);
      setValidating(false);
    }
  }

  if (!settings && !error) return null;

  return (
    <Card>
      <Stack gap={3}>
        <h2 className="neodns-account__heading">{t('settings.title')}</h2>
        <p className="neodns-account__note">{t('settings.description')}</p>
        {error ? <Alert tone="error">{error}</Alert> : null}
        {capabilities ? (
          <DescriptionList
            items={[
              {
                term: t('settings.capabilities.source'),
                description:
                  capabilities.source === 'agent'
                    ? `${t('settings.capabilities.agent')}${
                        capabilities.agent_version
                          ? ` (${capabilities.agent_version})`
                          : ''
                      }`
                    : capabilities.agent_version
                      ? t('settings.capabilities.legacy')
                      : t('settings.capabilities.minimum'),
              },
              {
                term: t('settings.capabilities.engine'),
                description: capabilities.engine_version ?? '—',
              },
              {
                term: t('settings.capabilities.schema'),
                description: String(capabilities.settings_schema_version),
              },
              {
                term: t('settings.capabilities.sections'),
                description: capabilities.sections.join(', ') || '—',
              },
            ]}
          />
        ) : null}
        {!schemaSupported ? (
          <Alert tone="warning">{t('settings.capabilities.unsupported')}</Alert>
        ) : null}
        <TextField
          label={t('settings.forwarders')}
          hint={t('settings.forwardersHint')}
          placeholder="8.8.8.8, 1.1.1.1"
          value={forwarders}
          onChange={(event) => setForwarders(event.target.value)}
          disabled={!schemaSupported}
        />
        <Switch
          label={t('settings.recursion')}
          hint={t('settings.recursionHint')}
          checked={recursion}
          onCheckedChange={setRecursion}
          disabled={!schemaSupported}
        />
        <Switch
          label={t('settings.dnssec')}
          hint={t('settings.dnssecHint')}
          checked={dnssec}
          onCheckedChange={setDnssec}
          disabled={!schemaSupported}
        />
        <TextField
          label={t('settings.listen')}
          hint={t('settings.listenHint')}
          placeholder="192.0.2.53"
          value={listenAddresses}
          onChange={(event) => setListenAddresses(event.target.value)}
          disabled={!schemaSupported}
        />
        <TextField
          label={t('settings.allowQuery')}
          hint={t('settings.allowQueryHint')}
          placeholder="any"
          value={allowQuery}
          onChange={(event) => setAllowQuery(event.target.value)}
          disabled={!schemaSupported}
        />
        <Switch
          label={t('settings.listenOnV6')}
          hint={t('settings.listenOnV6Hint')}
          checked={listenOnV6}
          onCheckedChange={setListenOnV6}
          disabled={!schemaSupported}
        />
        <TextField
          label={t('settings.port')}
          hint={t('settings.portHint')}
          type="number"
          min={1}
          max={65535}
          value={port}
          onChange={(event) => setPort(event.target.value)}
          disabled={!schemaSupported}
        />
        <TextField
          label={t('settings.transfer')}
          hint={t('settings.transferHint')}
          placeholder="10.0.0.0/8"
          value={allowTransfer}
          onChange={(event) => setAllowTransfer(event.target.value)}
          disabled={!schemaSupported}
        />
        <FormActions>
          <Button
            loading={saving}
            onClick={() => void save()}
            disabled={!settings || !schemaSupported}
          >
            {t('settings.save')}
          </Button>
          <Button
            variant="secondary"
            loading={previewing}
            disabled={!settings || validating || !schemaSupported}
            onClick={() => void requestPreview(false)}
          >
            {t('settings.preview')}
          </Button>
          {canControl ? (
            <Button
              variant="tertiary"
              loading={validating}
              disabled={!settings || previewing || !schemaSupported}
              onClick={() => void requestPreview(true)}
            >
              {t('settings.validate')}
            </Button>
          ) : null}
        </FormActions>

        {previewError ? <Alert tone="error">{previewError}</Alert> : null}

        {preview ? (
          <Stack gap={3}>
            <h3 className="neodns-account__heading">{t('settings.previewTitle')}</h3>
            <Badge tone={preview.changed ? 'warning' : 'success'}>
              {preview.changed ? t('settings.changed') : t('settings.unchanged')}
            </Badge>
            <p className="neodns-account__note">
              {t('settings.previewZones', {
                zones: preview.zones.length,
                records: preview.zones.reduce((sum, zone) => sum + zone.records, 0),
              })}
            </p>
            <Stack gap={1}>
              {preview.checks.map((check) => (
                <div key={check.name} className="neodns-actions">
                  <Badge
                    tone={
                      check.status === 'ok'
                        ? 'success'
                        : check.status === 'warning'
                          ? 'warning'
                          : 'danger'
                    }
                  >
                    {check.name}
                  </Badge>
                  <span className="neodns-account__note">{check.detail}</span>
                </div>
              ))}
            </Stack>
            {validation ? (
              <Alert
                tone={
                  validation.state === 'done'
                    ? 'success'
                    : validation.state === 'failed'
                      ? 'error'
                      : 'info'
                }
                title={t('settings.validationState', { state: validation.state })}
              >
                {validation.result ?? t('settings.validationPending')}
              </Alert>
            ) : null}
            <div className="neodns-diff" role="region" aria-label={t('settings.diff')}>
              {preview.diff.map((line, index) => (
                <div
                  key={`${line.kind}-${index}`}
                  className={`neodns-diff__line neodns-diff__line--${line.kind}`}
                >
                  {line.text === '' ? ' ' : line.text}
                </div>
              ))}
            </div>
          </Stack>
        ) : null}
      </Stack>
    </Card>
  );
}
