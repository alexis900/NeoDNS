import { useEffect, useState } from 'react';
import {
  Alert,
  Button,
  Dialog,
  FormActions,
  SelectField,
  Stack,
  TextField,
} from '@neoui/react';
import type {
  DnsRecord,
  RecordInput,
  RecordType,
  RecordTypeInfo,
  RecordUpdate,
} from '../api/types.js';
import { useI18n } from '../i18n.js';

function numberOrNull(value: string): number | null {
  if (value.trim() === '') return null;
  const parsed = Number.parseInt(value, 10);
  return Number.isFinite(parsed) ? parsed : null;
}

export function RecordDialog({
  open,
  record,
  types,
  pending,
  error,
  onClose,
  onSubmit,
}: {
  open: boolean;
  record: DnsRecord | null;
  types: RecordTypeInfo[];
  pending: boolean;
  error: string | null;
  onClose: () => void;
  onSubmit: (input: RecordInput | RecordUpdate) => void;
}) {
  const { t } = useI18n();
  const [name, setName] = useState(() => record?.name ?? '@');
  const [type, setType] = useState<RecordType>(
    () => record?.type ?? types[0]?.code ?? '',
  );
  const [ttl, setTtl] = useState(() => (record?.ttl == null ? '' : String(record.ttl)));
  const [value, setValue] = useState(() => record?.value ?? '');
  const [priority, setPriority] = useState(() =>
    record?.priority == null ? '' : String(record.priority),
  );
  const [weight, setWeight] = useState(() =>
    record?.weight == null ? '' : String(record.weight),
  );
  const [port, setPort] = useState(() => (record?.port == null ? '' : String(record.port)));

  useEffect(() => {
    if (!open) return;
    setName(record?.name ?? '@');
    setType(record?.type ?? types[0]?.code ?? '');
    setTtl(record?.ttl == null ? '' : String(record.ttl));
    setValue(record?.value ?? '');
    setPriority(record?.priority == null ? '' : String(record.priority));
    setWeight(record?.weight == null ? '' : String(record.weight));
    setPort(record?.port == null ? '' : String(record.port));
  }, [open, record, types]);

  const selected = types.find((item) => item.code === type);
  const usesPriority = selected?.uses_priority ?? false;
  const usesWeight = selected?.uses_weight ?? false;
  const usesPort = selected?.uses_port ?? false;
  const canSubmit = selected !== undefined && value.trim().length > 0 && !pending;

  function submit() {
    const payload: RecordUpdate = {
      name: name.trim() === '' ? '@' : name.trim(),
      ttl: numberOrNull(ttl),
      value: value.trim(),
      priority: usesPriority ? numberOrNull(priority) : null,
      weight: usesWeight ? numberOrNull(weight) : null,
      port: usesPort ? numberOrNull(port) : null,
    };
    onSubmit(record ? payload : { ...payload, type });
  }

  return (
    <Dialog
      open={open}
      title={record ? t('records.editor.edit') : t('records.editor.create')}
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
            onClick={submit}
          >
            {record ? t('common.save') : t('common.create')}
          </Button>
        </FormActions>
      }
    >
      <Stack gap={4}>
        <TextField
          label={t('common.name')}
          hint={t('records.name.hint')}
          value={name}
          onChange={(event) => setName(event.target.value)}
          autoComplete="off"
        />
        <SelectField
          label={t('common.type')}
          value={type}
          onChange={(event) => setType(event.target.value as RecordType)}
          disabled={record !== null}
        >
          {types.map((item) => (
            <option key={item.code} value={item.code}>
              {item.code}
            </option>
          ))}
        </SelectField>
        <TextField
          label={t('common.value')}
          hint={
            type === 'CNAME'
              ? t('records.cname.hint')
              : ['CAA', 'DS', 'SSHFP', 'TLSA'].includes(type)
                ? t('records.extended.hint')
                : t('records.value.hint')
          }
          value={value}
          onChange={(event) => setValue(event.target.value)}
          autoComplete="off"
          required
        />
        {usesPriority ? (
          <TextField
            label={t('common.priority')}
            type="number"
            min={0}
            max={65535}
            value={priority}
            onChange={(event) => setPriority(event.target.value)}
            required
          />
        ) : null}
        {usesWeight ? (
          <TextField
            label={t('common.weight')}
            type="number"
            min={0}
            max={65535}
            value={weight}
            onChange={(event) => setWeight(event.target.value)}
            required
          />
        ) : null}
        {usesPort ? (
          <TextField
            label={t('common.port')}
            type="number"
            min={0}
            max={65535}
            value={port}
            onChange={(event) => setPort(event.target.value)}
            required
          />
        ) : null}
        <TextField
          label={t('common.ttl')}
          hint={t('records.ttl.hint')}
          type="number"
          min={0}
          max={604800}
          value={ttl}
          onChange={(event) => setTtl(event.target.value)}
        />
        {error ? (
          <Alert tone="error" className="neodns-dialog-error">
            {error}
          </Alert>
        ) : null}
      </Stack>
    </Dialog>
  );
}
