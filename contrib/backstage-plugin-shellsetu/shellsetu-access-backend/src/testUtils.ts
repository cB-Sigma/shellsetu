import { Entity } from '@backstage/catalog-model';
import { AccessSettings } from './settings';

/** The trusted origin locations of the tests. */
export const SERVERS_LOCATION = 'url:https://git.example.com/infra/servers.yaml';
export const PEOPLE_LOCATION = 'url:https://git.example.com/infra/org.yaml';
/** Somewhere anyone could register. */
export const UNTRUSTED_LOCATION = 'url:https://git.example.com/someone/scratch.yaml';

export const TOKEN = 'test-only-relay-token-0123456789abcdef';

/** Settings that trust the two locations above. */
export function testSettings(overrides: Partial<AccessSettings> = {}): AccessSettings {
  return {
    relayToken: TOKEN,
    servers: { locations: [SERVERS_LOCATION], subLocations: [], namespaces: [] },
    people: { locations: [PEOPLE_LOCATION], subLocations: [], namespaces: [] },
    membershipFrom: 'group',
    allowChosenPorts: false,
    readAll: { users: [], groups: [] },
    problems: [],
    warnings: [],
    ...overrides,
  };
}

/** A catalog Resource as the catalog serves it, with its resolved ownedBy relation. */
export function serverEntity(
  name: string,
  annotations: Record<string, string>,
  owner = 'group:default/team-web',
  options: { type?: string; origin?: string; emitter?: string; orphan?: boolean } = {},
): Entity {
  return {
    apiVersion: 'backstage.io/v1alpha1',
    kind: 'Resource',
    metadata: {
      name,
      namespace: 'default',
      annotations: {
        'backstage.io/managed-by-origin-location': options.origin ?? SERVERS_LOCATION,
        'backstage.io/managed-by-location': options.emitter ?? options.origin ?? SERVERS_LOCATION,
        ...(options.orphan ? { 'backstage.io/orphan': 'true' } : {}),
        ...annotations,
      },
    },
    spec: { type: options.type ?? 'ssh-server', owner },
    relations: owner ? [{ type: 'ownedBy', targetRef: owner }] : [],
  };
}

export function userEntity(name: string, email: string | undefined, groups: string[], options: { origin?: string; emitter?: string; orphan?: boolean } = {}): Entity {
  return {
    apiVersion: 'backstage.io/v1alpha1',
    kind: 'User',
    metadata: {
      name,
      namespace: 'default',
      annotations: {
        'backstage.io/managed-by-origin-location': options.origin ?? PEOPLE_LOCATION,
        'backstage.io/managed-by-location': options.emitter ?? options.origin ?? PEOPLE_LOCATION,
        ...(options.orphan ? { 'backstage.io/orphan': 'true' } : {}),
      },
    },
    spec: { profile: email === undefined ? {} : { email, displayName: name } },
    relations: groups.map(group => ({ type: 'memberOf', targetRef: group })),
  };
}

export function groupEntity(name: string, options: { origin?: string; emitter?: string; orphan?: boolean; members?: string[] } = {}): Entity {
  return {
    apiVersion: 'backstage.io/v1alpha1',
    kind: 'Group',
    metadata: {
      name,
      namespace: 'default',
      annotations: {
        'backstage.io/managed-by-origin-location': options.origin ?? PEOPLE_LOCATION,
        'backstage.io/managed-by-location': options.emitter ?? options.origin ?? PEOPLE_LOCATION,
        ...(options.orphan ? { 'backstage.io/orphan': 'true' } : {}),
      },
    },
    spec: { type: 'team', children: [], members: options.members ?? [] },
  };
}
