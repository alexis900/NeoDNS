import { useEffect, useState } from 'react';
import type { ApiClient, Changelog } from '../api/types.js';

export function useChangelog(client: ApiClient) {
  const [changelog, setChangelog] = useState<Changelog | null>(null);

  useEffect(() => {
    let active = true;
    client
      .getChangelog()
      .then((value) => active && setChangelog(value))
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [client]);

  return changelog;
}
