import type {
  AgentCommand,
  ApiClient,
  Changelog,
  CommandInput,
  DnsRecord,
  DnsSettings,
  DnsSettingsInput,
  EngineStatus,
  Preview,
  PreviewRequest,
  RecordInput,
  RecordRevision,
  RecordTypeInfo,
  RecordUpdate,
  Session,
  ServicesStatus,
  SettingsCapabilities,
  SettingsRevision,
  SettingsRevisionSummary,
  SystemInfo,
  Zone,
  ZoneConfigRevision,
  ZoneInput,
  ZoneWarning,
} from './types.js';

function readCookie(name: string): string | null {
  if (typeof document === 'undefined') return null;
  for (const part of document.cookie.split(';')) {
    const [key, ...rest] = part.trim().split('=');
    if (key === name) return decodeURIComponent(rest.join('='));
  }
  return null;
}

export class ApiRequestError extends Error {
  readonly status: number;
  readonly detail: string;

  constructor(status: number, detail: string) {
    super(detail);
    this.name = 'ApiRequestError';
    this.status = status;
    this.detail = detail;
  }
}

async function request(path: string, init?: RequestInit): Promise<Response> {
  const method = (init?.method ?? 'GET').toUpperCase();
  const mutating = ['POST', 'PUT', 'PATCH', 'DELETE'].includes(method);
  const csrf = mutating ? readCookie('neodns_csrf') : null;
  return fetch(path, {
    ...init,
    credentials: 'include',
    headers: {
      'Content-Type': 'application/json',
      ...(csrf ? { 'X-CSRF-Token': csrf } : {}),
      ...(init?.headers ?? {}),
    },
  });
}

async function json<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await request(path, init);
  if (!response.ok) {
    let detail = `HTTP ${response.status}`;
    try {
      const problem = (await response.json()) as { detail?: unknown };
      if (typeof problem.detail === 'string') detail = problem.detail;
    } catch {
      // Keep the status fallback.
    }
    throw new ApiRequestError(response.status, detail);
  }
  return (await response.json()) as T;
}

async function empty(path: string, init?: RequestInit): Promise<void> {
  const response = await request(path, init);
  if (!response.ok) {
    let detail = `HTTP ${response.status}`;
    try {
      const problem = (await response.json()) as { detail?: unknown };
      if (typeof problem.detail === 'string') detail = problem.detail;
    } catch {
      // Keep the status fallback.
    }
    throw new ApiRequestError(response.status, detail);
  }
}

function zoneOptionsBody(input: ZoneInput): Record<string, unknown> {
  return {
    primary_ns: input.primary_ns ?? null,
    admin_email: input.admin_email ?? null,
    soa_refresh: input.soa_refresh ?? null,
    soa_retry: input.soa_retry ?? null,
    soa_expire: input.soa_expire ?? null,
    soa_minimum: input.soa_minimum ?? null,
    ns: input.ns ?? null,
  };
}

function recordBody(input: RecordInput | RecordUpdate): string {
  return JSON.stringify({
    name: input.name,
    ttl: input.ttl,
    value: input.value,
    priority: input.priority,
    weight: input.weight,
    port: input.port,
    ...('type' in input ? { type: input.type } : {}),
  });
}

export const httpClient: ApiClient = {
  async getSession(): Promise<Session | null> {
    const response = await request('/v1/auth/session');
    if (response.status === 401) return null;
    if (!response.ok) throw new ApiRequestError(response.status, 'session');
    return (await response.json()) as Session;
  },

  getSystemInfo(): Promise<SystemInfo> {
    return json<SystemInfo>('/v1/system/info');
  },

  getChangelog(): Promise<Changelog> {
    return json<Changelog>('/v1/system/changelog');
  },

  getServices(): Promise<ServicesStatus> {
    return json<ServicesStatus>('/v1/services');
  },

  getDnsSettings(): Promise<DnsSettings> {
    return json<DnsSettings>('/v1/settings/dns');
  },

  getDnsSettingsCapabilities(): Promise<SettingsCapabilities> {
    return json<SettingsCapabilities>('/v1/settings/dns/capabilities');
  },

  updateDnsSettings(input: DnsSettingsInput): Promise<DnsSettings> {
    return json<DnsSettings>('/v1/settings/dns', {
      method: 'PUT',
      body: JSON.stringify(input),
    });
  },

  listDnsSettingsRevisions(params: { limit?: number; offset?: number } = {}): Promise<SettingsRevisionSummary[]> {
    const query = new URLSearchParams();
    if (params.limit !== undefined) query.set('limit', String(params.limit));
    if (params.offset !== undefined) query.set('offset', String(params.offset));
    const encoded = query.toString();
    const suffix = encoded.length > 0 ? `?${encoded}` : '';
    return json<SettingsRevisionSummary[]>(`/v1/settings/dns/revisions${suffix}`);
  },

  getDnsSettingsRevision(id: number): Promise<SettingsRevision> {
    return json<SettingsRevision>(`/v1/settings/dns/revisions/${id}`);
  },

  restoreDnsSettingsRevision(id: number): Promise<DnsSettings> {
    return json<DnsSettings>(`/v1/settings/dns/revisions/${id}/restore`, {
      method: 'POST',
    });
  },

  previewDnsSettings(
    input: DnsSettingsInput,
    request: Omit<PreviewRequest, 'settings'> = {},
  ): Promise<Preview> {
    return json<Preview>('/v1/dns/preview', {
      method: 'POST',
      body: JSON.stringify({ ...request, settings: input }),
    });
  },

  retryPublications(): Promise<void> {
    return empty('/v1/dns/publications/retry', { method: 'POST' });
  },

  getEngineStatus(): Promise<EngineStatus> {
    return json<EngineStatus>('/v1/dns/engine/status');
  },

  freezeEngine(reason: string): Promise<void> {
    return empty('/v1/dns/engine/freeze', {
      method: 'POST',
      body: JSON.stringify({ reason }),
    });
  },

  resumeEngine(): Promise<void> {
    return empty('/v1/dns/engine/resume', { method: 'POST' });
  },

  listCommands(limit = 20): Promise<AgentCommand[]> {
    return json<AgentCommand[]>(`/v1/dns/commands?limit=${limit}`);
  },

  getCommand(id: string): Promise<AgentCommand> {
    return json<AgentCommand>(`/v1/dns/commands/${id}`);
  },

  enqueueCommand(input: CommandInput): Promise<{ id: string }> {
    return json<{ id: string }>('/v1/dns/commands', {
      method: 'POST',
      body: JSON.stringify(input),
    });
  },

  async logout(): Promise<string | null> {
    const body = await json<{ logout_url: string | null }>('/v1/auth/logout', {
      method: 'POST',
    });
    return body.logout_url;
  },

  listZones(search?: string): Promise<Zone[]> {
    const query = search ? `?search=${encodeURIComponent(search)}` : '';
    return json<Zone[]>(`/v1/zones${query}`);
  },

  createZone(input: ZoneInput): Promise<Zone> {
    return json<Zone>('/v1/zones', {
      method: 'POST',
      body: JSON.stringify({
        name: input.name,
        description: input.description,
        default_ttl: input.default_ttl,
        ...zoneOptionsBody(input),
      }),
    });
  },

  updateZone(id: string, input: ZoneInput): Promise<Zone> {
    return json<Zone>(`/v1/zones/${id}`, {
      method: 'PUT',
      body: JSON.stringify({
        name: input.name,
        description: input.description,
        default_ttl: input.default_ttl,
        enabled: input.enabled ?? true,
        ...zoneOptionsBody(input),
      }),
    });
  },

  getZoneWarnings(zoneId: string): Promise<ZoneWarning[]> {
    return json<ZoneWarning[]>(`/v1/zones/${zoneId}/warnings`);
  },

  listZoneConfigHistory(
    zoneId: string,
    params: { limit?: number; offset?: number } = {},
  ): Promise<ZoneConfigRevision[]> {
    const query = new URLSearchParams();
    if (params.limit !== undefined) query.set('limit', String(params.limit));
    if (params.offset !== undefined) query.set('offset', String(params.offset));
    const encoded = query.toString();
    return json<ZoneConfigRevision[]>(
      `/v1/zones/${zoneId}/config-history${encoded ? `?${encoded}` : ''}`,
    );
  },

  restoreZoneConfig(zoneId: string, revisionId: number): Promise<Zone> {
    return json<Zone>(`/v1/zones/${zoneId}/config-history/${revisionId}/restore`, {
      method: 'POST',
    });
  },

  deleteZone(id: string): Promise<void> {
    return empty(`/v1/zones/${id}`, { method: 'DELETE' });
  },

  listRecordTypes(): Promise<RecordTypeInfo[]> {
    return json<RecordTypeInfo[]>('/v1/record-types');
  },

  listRecords(
    zoneId: string,
    params: { search?: string; limit?: number; offset?: number } = {},
  ): Promise<DnsRecord[]> {
    const query = new URLSearchParams();
    if (params.search) query.set('search', params.search);
    if (params.limit) query.set('limit', String(params.limit));
    if (params.offset) query.set('offset', String(params.offset));
    const suffix = query.toString() ? `?${query}` : '';
    return json<DnsRecord[]>(`/v1/zones/${zoneId}/records${suffix}`);
  },

  createRecord(zoneId: string, input: RecordInput): Promise<DnsRecord> {
    return json<DnsRecord>(`/v1/zones/${zoneId}/records`, {
      method: 'POST',
      body: recordBody(input),
    });
  },

  updateRecord(id: string, input: RecordUpdate): Promise<DnsRecord> {
    return json<DnsRecord>(`/v1/records/${id}`, {
      method: 'PUT',
      body: recordBody(input),
    });
  },

  deleteRecord(id: string): Promise<void> {
    return empty(`/v1/records/${id}`, { method: 'DELETE' });
  },

  listRecordHistory(
    zoneId: string,
    params: { recordId?: string; limit?: number; offset?: number } = {},
  ): Promise<RecordRevision[]> {
    const query = new URLSearchParams();
    if (params.recordId) query.set('record_id', params.recordId);
    if (params.limit) query.set('limit', String(params.limit));
    if (params.offset) query.set('offset', String(params.offset));
    const suffix = query.toString() ? `?${query}` : '';
    return json<RecordRevision[]>(`/v1/zones/${zoneId}/history${suffix}`);
  },

  restoreRecord(zoneId: string, revisionId: number): Promise<DnsRecord> {
    return json<DnsRecord>(
      `/v1/zones/${zoneId}/history/${revisionId}/restore`,
      { method: 'POST' },
    );
  },
};
