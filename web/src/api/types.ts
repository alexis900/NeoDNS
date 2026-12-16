export type Session = {
  authenticated: boolean;
  subject_id: string;
  organization_id: string;
  organization: string;
  display_name: string | null;
  email: string | null;
  permissions: string[];
  aal: number;
  amr: string[];
  expires_at: string;
};

export type SystemInfo = {
  name: string;
  version: string;
  issuer: string;
};

export type Changelog = {
  version: string;
  markdown: string;
};

export type ServicesStatus = {
  version: string;
  public_url: string;
  snapshot: {
    configured: boolean;
    version: string;
    zones: number;
    records: number;
    endpoint: string;
  };
  bind: {
    address: string;
    reachable: boolean;
  } | null;
  publication: {
    engine: string;
    applied_version: string | null;
    applied_at: string | null;
    total_zones: number;
    applied_zones: number;
    pending_zones: number;
    failed_zones: number;
    drift: boolean;
    state: string;
    last_error: string | null;
    zones: Array<{
      zone_id: string;
      zone_name: string;
      state: string;
      version: string;
      applied_at: string | null;
      error: string | null;
      updated_at: string;
    }>;
  } | null;
  agent: {
    engine: string;
    agent_version: string | null;
    last_seen_at: string;
    stale: boolean;
    refresh_requested: boolean;
  } | null;
};

export type BindOptions = {
  options: Record<string, unknown>;
  security: Record<string, unknown>;
  logging: Record<string, unknown>;
  statistics: Record<string, unknown>;
  dnssec: Record<string, unknown>;
  views: Record<string, unknown>;
};

export type SettingsCapabilities = {
  source: 'agent' | 'minimum';
  agent_version: string | null;
  engine_version: string | null;
  settings_schema_version: number;
  sections: string[];
};

export type DnsSettings = {
  engine: string;
  forwarders: string[];
  recursion: boolean;
  dnssec_validation: boolean;
  listen_addresses: string[];
  allow_transfer: string[];
  allow_query: string[];
  listen_on_v6: boolean;
  port: number;
  bind_options: BindOptions;
  updated_at: string | null;
};

export type DnsSettingsInput = {
  forwarders: string[];
  recursion: boolean;
  dnssec_validation: boolean;
  listen_addresses: string[];
  allow_transfer: string[];
  allow_query: string[];
  listen_on_v6: boolean;
  port: number;
  bind_options: BindOptions;
};

export type SettingsChange = {
  field: string;
  before: unknown;
  after: unknown;
};

export type SettingsRevisionSummary = {
  id: number;
  engine: string;
  action: 'created' | 'updated' | 'restored';
  restored_from: number | null;
  config_hash: string;
  actor_id: string | null;
  actor_email: string | null;
  created_at: string;
};

export type SettingsRevision = SettingsRevisionSummary & {
  config: DnsSettings;
  changes: SettingsChange[];
};

export type Zone = {
  id: string;
  name: string;
  description: string;
  default_ttl: number;
  enabled: boolean;
  primary_ns: string | null;
  admin_email: string | null;
  soa_refresh: number | null;
  soa_retry: number | null;
  soa_expire: number | null;
  soa_minimum: number | null;
  ns: string[] | null;
  organization: string;
  created_at: string;
  updated_at: string;
};

export type ZoneInput = {
  name: string;
  description: string;
  default_ttl: number;
  enabled?: boolean;
  primary_ns?: string | null;
  admin_email?: string | null;
  soa_refresh?: number | null;
  soa_retry?: number | null;
  soa_expire?: number | null;
  soa_minimum?: number | null;
  ns?: string[] | null;
};

export type ZoneWarning = {
  code: string;
  subject: string;
  message: string;
};

export type ZoneConfigChange = {
  field: string;
  before: string | null;
  after: string | null;
};

export type ZoneConfigRevision = {
  id: number;
  zone_id: string;
  action: 'created' | 'updated' | 'restored';
  restored_from: number | null;
  config_hash: string;
  actor_id: string | null;
  actor_email: string | null;
  created_at: string;
  changes: ZoneConfigChange[];
};

export type RecordType = string;

export type RecordTypeInfo = {
  code: RecordType;
  description: string;
  uses_priority: boolean;
  uses_weight: boolean;
  uses_port: boolean;
  enabled: boolean;
};

export type DnsRecord = {
  id: string;
  zone_id: string;
  name: string;
  type: RecordType;
  ttl: number | null;
  value: string;
  priority: number | null;
  weight: number | null;
  port: number | null;
  created_at: string;
  updated_at: string;
};

export type RecordInput = {
  name: string;
  type: RecordType;
  ttl: number | null;
  value: string;
  priority: number | null;
  weight: number | null;
  port: number | null;
};

export type RecordUpdate = Omit<RecordInput, 'type'>;

export type ApiClient = {
  getSession(): Promise<Session | null>;
  getSystemInfo(): Promise<SystemInfo>;
  getChangelog(): Promise<Changelog>;
  getServices(): Promise<ServicesStatus>;
  getDnsSettings(): Promise<DnsSettings>;
  getDnsSettingsCapabilities(): Promise<SettingsCapabilities>;
  updateDnsSettings(input: DnsSettingsInput): Promise<DnsSettings>;
  listDnsSettingsRevisions(params?: { limit?: number; offset?: number }): Promise<SettingsRevisionSummary[]>;
  getDnsSettingsRevision(id: number): Promise<SettingsRevision>;
  restoreDnsSettingsRevision(id: number): Promise<DnsSettings>;
  previewDnsSettings(input: DnsSettingsInput, request?: Omit<PreviewRequest, 'settings'>): Promise<Preview>;
  retryPublications(): Promise<void>;
  getEngineStatus(): Promise<EngineStatus>;
  freezeEngine(reason: string): Promise<void>;
  resumeEngine(): Promise<void>;
  listCommands(limit?: number): Promise<AgentCommand[]>;
  getCommand(id: string): Promise<AgentCommand>;
  enqueueCommand(input: CommandInput): Promise<{ id: string }>;
  logout(): Promise<string | null>;
  listZones(search?: string): Promise<Zone[]>;
  createZone(input: ZoneInput): Promise<Zone>;
  updateZone(id: string, input: ZoneInput): Promise<Zone>;
  deleteZone(id: string): Promise<void>;
  getZoneWarnings(zoneId: string): Promise<ZoneWarning[]>;
  listZoneConfigHistory(zoneId: string, params?: { limit?: number; offset?: number }): Promise<ZoneConfigRevision[]>;
  restoreZoneConfig(zoneId: string, revisionId: number): Promise<Zone>;
  listRecordTypes(): Promise<RecordTypeInfo[]>;
  listRecords(
    zoneId: string,
    params?: { search?: string; limit?: number; offset?: number },
  ): Promise<DnsRecord[]>;
  createRecord(zoneId: string, input: RecordInput): Promise<DnsRecord>;
  updateRecord(id: string, input: RecordUpdate): Promise<DnsRecord>;
  deleteRecord(id: string): Promise<void>;
  listRecordHistory(zoneId: string, params?: { recordId?: string; limit?: number; offset?: number }): Promise<RecordRevision[]>;
  restoreRecord(zoneId: string, revisionId: number): Promise<DnsRecord>;
};

export type EngineZoneStatus = {
  name: string;
  desired_serial: number;
  served_serial: number | null;
  in_sync: boolean;
};

export type EngineStatus = {
  engine: string;
  agent_version: string | null;
  last_seen_at: string | null;
  status_updated_at: string | null;
  version: string | null;
  raw: string | null;
  uptime_seconds: number | null;
  last_reload_at: string | null;
  frozen: boolean;
  freeze_reason: string | null;
  frozen_at: string | null;
  zones: EngineZoneStatus[];
};

export type CommandKind = 'rollback' | 'reload' | 'notify' | 'validate';

export type AgentCommand = {
  id: string;
  kind: CommandKind;
  payload?: unknown;
  state: 'pending' | 'running' | 'done' | 'failed';
  created_at: string;
  claimed_at: string | null;
  completed_at: string | null;
  result: string | null;
};

export type CommandInput = {
  kind: CommandKind;
  payload?: Record<string, unknown>;
};

export type PreviewBind = {
  bind_zones_dir?: string;
  bind_directory?: string;
  primary_ns?: string;
  admin_email?: string;
  allow_query?: string[];
  listen_on_v6?: boolean;
  port?: number;
};

export type PreviewRequest = {
  settings?: DnsSettingsInput;
  bind?: PreviewBind;
  include_zone_files?: boolean;
  validate_with_agent?: boolean;
};

export type PreviewDiffLine = { kind: 'equal' | 'added' | 'removed'; text: string };
export type PreviewCheck = { name: string; status: 'ok' | 'warning' | 'error'; detail: string };
export type PreviewZone = { id: string; name: string; records: number; sha256: string };

export type Preview = {
  changed: boolean;
  settings: DnsSettings;
  zones: PreviewZone[];
  named_conf: string;
  current_named_conf: string;
  diff: PreviewDiffLine[];
  checks: PreviewCheck[];
  zone_files?: Array<{ name: string; content: string }>;
  validation_command_id?: string;
};

export type RecordChange = {
  field: string;
  before: string | null;
  after: string | null;
};

export type RecordRevision = {
  id: number;
  record_id: string;
  revision: number;
  action: 'created' | 'updated' | 'deleted' | 'restored';
  record: DnsRecord;
  actor_email: string | null;
  occurred_at: string;
  changes: RecordChange[];
};
