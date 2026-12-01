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

export type DnsSettings = {
  engine: string;
  forwarders: string[];
  recursion: boolean;
  dnssec_validation: boolean;
  listen_addresses: string[];
  allow_transfer: string[];
  updated_at: string | null;
};

export type DnsSettingsInput = {
  forwarders: string[];
  recursion: boolean;
  dnssec_validation: boolean;
  listen_addresses: string[];
  allow_transfer: string[];
};

export type Zone = {
  id: string;
  name: string;
  description: string;
  default_ttl: number;
  organization: string;
  created_at: string;
  updated_at: string;
};

export type ZoneInput = {
  name: string;
  description: string;
  default_ttl: number;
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
  updateDnsSettings(input: DnsSettingsInput): Promise<DnsSettings>;
  retryPublications(): Promise<void>;
  logout(): Promise<string | null>;
  listZones(search?: string): Promise<Zone[]>;
  createZone(input: ZoneInput): Promise<Zone>;
  updateZone(id: string, input: ZoneInput): Promise<Zone>;
  deleteZone(id: string): Promise<void>;
  listRecordTypes(): Promise<RecordTypeInfo[]>;
  listRecords(zoneId: string): Promise<DnsRecord[]>;
  createRecord(zoneId: string, input: RecordInput): Promise<DnsRecord>;
  updateRecord(id: string, input: RecordUpdate): Promise<DnsRecord>;
  deleteRecord(id: string): Promise<void>;
};
