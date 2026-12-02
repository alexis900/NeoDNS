import { useEffect, useState } from 'react';
import type { ApiClient, Zone } from '../api/types.js';
import { ApiRequestError } from '../api/http.js';

export function useZones({
  client,
  onSessionExpired,
  loadErrorMessage,
}: {
  client: ApiClient;
  onSessionExpired: () => void;
  loadErrorMessage: string;
}) {
  const [zones, setZones] = useState<Zone[] | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [selectedId, setSelectedId] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    client
      .listZones()
      .then((result) => {
        if (!active) return;
        setZones(result);
        setSelectedId((current) =>
          current && result.some((zone) => zone.id === current)
            ? current
            : (result[0]?.id ?? null),
        );
      })
      .catch((error: unknown) => {
        if (!active) return;
        if (error instanceof ApiRequestError && error.status === 401) {
          onSessionExpired();
          return;
        }
        setLoadError(loadErrorMessage);
      });
    return () => {
      active = false;
    };
  }, [client, onSessionExpired, loadErrorMessage]);

  const selected = zones?.find((zone) => zone.id === selectedId) ?? null;

  return { zones, setZones, loadError, selectedId, setSelectedId, selected };
}
