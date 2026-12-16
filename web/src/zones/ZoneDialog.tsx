import { useEffect, useState } from 'react';
import {
  Alert,
  Button,
  Dialog,
  FormActions,
  Stack,
  Switch,
  TextAreaField,
  TextField,
} from '@neoui/react';
import type { Zone, ZoneInput, ZoneWarning } from '../api/types.js';
import { useI18n } from '../i18n.js';

function optionalNumber(value: string): number | null {
  if (value.trim() === '') return null;
  const parsed = Number.parseInt(value, 10);
  return Number.isFinite(parsed) ? parsed : null;
}

function parseList(value: string): string[] {
  return value
    .split(/[\s,]+/)
    .map((item) => item.trim())
    .filter(Boolean);
}

function warningText(
  warning: ZoneWarning,
  t: (key: string, variables?: Record<string, string | number>) => string,
): string {
  const key = `zones.warning.${warning.code}`;
  const translated = t(key, { name: warning.subject });
  return translated === key ? warning.message : translated;
}

export function ZoneDialog({
  open,
  zone,
  warnings = [],
  pending,
  error,
  onClose,
  onSubmit,
}: {
  open: boolean;
  zone: Zone | null;
  warnings?: ZoneWarning[];
  pending: boolean;
  error: string | null;
  onClose: () => void;
  onSubmit: (input: ZoneInput) => void;
}) {
  const { t } = useI18n();
  const [name, setName] = useState(() => zone?.name ?? '');
  const [description, setDescription] = useState(() => zone?.description ?? '');
  const [ttl, setTtl] = useState(() => String(zone?.default_ttl ?? 3600));
  const [enabled, setEnabled] = useState(() => zone?.enabled ?? true);
  const [primaryNs, setPrimaryNs] = useState(() => zone?.primary_ns ?? '');
  const [adminEmail, setAdminEmail] = useState(() => zone?.admin_email ?? '');
  const [ns, setNs] = useState(() => zone?.ns?.join(', ') ?? '');
  const [soaRefresh, setSoaRefresh] = useState(() =>
    zone?.soa_refresh == null ? '' : String(zone.soa_refresh),
  );
  const [soaRetry, setSoaRetry] = useState(() =>
    zone?.soa_retry == null ? '' : String(zone.soa_retry),
  );
  const [soaExpire, setSoaExpire] = useState(() =>
    zone?.soa_expire == null ? '' : String(zone.soa_expire),
  );
  const [soaMinimum, setSoaMinimum] = useState(() =>
    zone?.soa_minimum == null ? '' : String(zone.soa_minimum),
  );

  useEffect(() => {
    if (!open) return;
    setName(zone?.name ?? '');
    setDescription(zone?.description ?? '');
    setTtl(String(zone?.default_ttl ?? 3600));
    setEnabled(zone?.enabled ?? true);
    setPrimaryNs(zone?.primary_ns ?? '');
    setAdminEmail(zone?.admin_email ?? '');
    setNs(zone?.ns?.join(', ') ?? '');
    setSoaRefresh(zone?.soa_refresh == null ? '' : String(zone.soa_refresh));
    setSoaRetry(zone?.soa_retry == null ? '' : String(zone.soa_retry));
    setSoaExpire(zone?.soa_expire == null ? '' : String(zone.soa_expire));
    setSoaMinimum(zone?.soa_minimum == null ? '' : String(zone.soa_minimum));
  }, [open, zone]);

  const parsedTtl = Number.parseInt(ttl, 10);
  const ttlValid = Number.isFinite(parsedTtl) && parsedTtl >= 0 && parsedTtl <= 604800;
  const timersValid = [soaRefresh, soaRetry, soaExpire].every((value) => {
    const parsed = optionalNumber(value);
    return value.trim() === '' || (parsed !== null && parsed > 0);
  });
  const minimumValid = (() => {
    const parsed = optionalNumber(soaMinimum);
    return soaMinimum.trim() === '' || (parsed !== null && parsed >= 0 && parsed <= 604800);
  })();
  const canSubmit =
    name.trim().length > 0 && ttlValid && timersValid && minimumValid && !pending;

  return (
    <Dialog
      open={open}
      title={zone ? t('zones.editor.edit') : t('zones.editor.create')}
      closeLabel={t('common.close')}
      onClose={onClose}
      footer={
        <FormActions>
          <Button variant="secondary" onClick={onClose} disabled={pending}>
            {t('common.cancel')}
          </Button>
          <Button
            loading={pending}
            loadingLabel={t('common.loading')}
            disabled={!canSubmit}
            onClick={() =>
              onSubmit({
                name: name.trim(),
                description: description.trim(),
                default_ttl: parsedTtl,
                enabled: zone ? enabled : true,
                primary_ns: primaryNs.trim() || null,
                admin_email: adminEmail.trim() || null,
                soa_refresh: optionalNumber(soaRefresh),
                soa_retry: optionalNumber(soaRetry),
                soa_expire: optionalNumber(soaExpire),
                soa_minimum: optionalNumber(soaMinimum),
                ns: parseList(ns).length > 0 ? parseList(ns) : null,
              })
            }
          >
            {zone ? t('common.save') : t('common.create')}
          </Button>
        </FormActions>
      }
    >
      <Stack gap={4}>
        <TextField
          label={t('common.name')}
          hint={t('zones.name.hint')}
          value={name}
          onChange={(event) => setName(event.target.value)}
          autoComplete="off"
          required
        />
        <TextAreaField
          label={t('common.description')}
          value={description}
          onChange={(event) => setDescription(event.target.value)}
          rows={3}
        />
        <TextField
          label={t('common.ttl')}
          hint={t('zones.ttl.hint')}
          type="number"
          min={0}
          max={604800}
          value={ttl}
          onChange={(event) => setTtl(event.target.value)}
          error={ttlValid ? undefined : t('zones.ttl.hint')}
          required
        />
        {zone ? (
          <Switch
            label={t('zones.enabled')}
            hint={t('zones.enabledHint')}
            checked={enabled}
            onCheckedChange={setEnabled}
          />
        ) : null}

        <h3 className="neodns-account__heading">{t('zones.soa.title')}</h3>
        <p className="neodns-account__note">{t('zones.soa.description')}</p>
        <TextField
          label={t('zones.primaryNs')}
          hint={t('zones.primaryNs.hint')}
          placeholder="ns1.example"
          value={primaryNs}
          onChange={(event) => setPrimaryNs(event.target.value)}
          autoComplete="off"
        />
        <TextField
          label={t('zones.adminEmail')}
          hint={t('zones.adminEmail.hint')}
          placeholder="hostmaster@example.com"
          value={adminEmail}
          onChange={(event) => setAdminEmail(event.target.value)}
          autoComplete="off"
        />
        <TextField
          label={t('zones.ns')}
          hint={t('zones.ns.hint')}
          placeholder="ns1.example, ns2.example"
          value={ns}
          onChange={(event) => setNs(event.target.value)}
          autoComplete="off"
        />
        <TextField
          label={t('zones.soaRefresh')}
          hint={t('zones.soaRefresh.hint')}
          type="number"
          min={1}
          value={soaRefresh}
          onChange={(event) => setSoaRefresh(event.target.value)}
        />
        <TextField
          label={t('zones.soaRetry')}
          hint={t('zones.soaRetry.hint')}
          type="number"
          min={1}
          value={soaRetry}
          onChange={(event) => setSoaRetry(event.target.value)}
        />
        <TextField
          label={t('zones.soaExpire')}
          hint={t('zones.soaExpire.hint')}
          type="number"
          min={1}
          value={soaExpire}
          onChange={(event) => setSoaExpire(event.target.value)}
        />
        <TextField
          label={t('zones.soaMinimum')}
          hint={t('zones.soaMinimum.hint')}
          type="number"
          min={0}
          max={604800}
          value={soaMinimum}
          onChange={(event) => setSoaMinimum(event.target.value)}
        />
        {warnings.length > 0 ? (
          <Alert tone="warning" title={t('zones.warnings.title')}>
            <Stack gap={1}>
              {warnings.map((warning) => (
                <span key={`${warning.code}-${warning.subject}`}>
                  {warningText(warning, t)}
                </span>
              ))}
            </Stack>
          </Alert>
        ) : null}
        {error ? (
          <Alert tone="error" className="neodns-dialog-error">
            {error}
          </Alert>
        ) : null}
      </Stack>
    </Dialog>
  );
}
