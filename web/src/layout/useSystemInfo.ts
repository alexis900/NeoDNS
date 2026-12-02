import { useEffect, useState } from 'react';
import type { ApiClient, SystemInfo } from '../api/types.js';

export function useSystemInfo(client: ApiClient) {
  const [info, setInfo] = useState<SystemInfo | null>(null);

  useEffect(() => {
    let active = true;
    client
      .getSystemInfo()
      .then((value) => active && setInfo(value))
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [client]);

  return info;
}
