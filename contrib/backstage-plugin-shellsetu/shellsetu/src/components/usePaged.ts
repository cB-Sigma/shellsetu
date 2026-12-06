import { useCallback } from 'react';
import { fetchApiRef, useApi } from '@backstage/frontend-plugin-api';
import { Page } from '../types';

/** Thrown when the backend plugin is not installed (its routes answer 404). */
export class NotInstalledError extends Error {}

/** Fetches one page of a backend list: `plugin://<pluginId>/<path>?limit&offset&...`. */
export function usePageFetcher<T>(pluginId: string) {
  const { fetch } = useApi(fetchApiRef);
  return useCallback(
    async (path: string, params: Record<string, string | number | undefined>): Promise<Page<T>> => {
      const query = new URLSearchParams();
      for (const [key, value] of Object.entries(params)) if (value !== undefined && value !== '') query.set(key, String(value));
      const response = await fetch(`plugin://${pluginId}/${path}?${query}`);
      if (response.status === 404) throw new NotInstalledError(`${pluginId} is not installed`);
      if (!response.ok) throw new Error(`${response.status} ${response.statusText}`);
      return (await response.json()) as Page<T>;
    },
    [fetch, pluginId],
  );
}
