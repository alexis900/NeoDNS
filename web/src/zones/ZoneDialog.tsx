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
import type { Zone, ZoneInput } from '../api/types.js';
import { useI18n } from '../i18n.js';

export function ZoneDialog({
  open,
  zone,
  pending,
  error,
  onClose,
  onSubmit,
}: {
  open: boolean;
  zone: Zone | null;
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

  useEffect(() => {
    if (!open) return;
    setName(zone?.name ?? '');
    setDescription(zone?.description ?? '');
    setTtl(String(zone?.default_ttl ?? 3600));
    setEnabled(zone?.enabled ?? true);
  }, [open, zone]);

  const parsedTtl = Number.parseInt(ttl, 10);
  const ttlValid = Number.isFinite(parsedTtl) && parsedTtl >= 0 && parsedTtl <= 604800;
  const canSubmit = name.trim().length > 0 && ttlValid && !pending;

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
        {error ? (
          <Alert tone="error" className="neodns-dialog-error">
            {error}
          </Alert>
        ) : null}
      </Stack>
    </Dialog>
  );
}
