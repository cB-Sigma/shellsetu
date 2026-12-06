import { Config } from '@backstage/config';
import { Entity, parseEntityRef, stringifyEntityRef } from '@backstage/catalog-model';
import { hostAllowed, parseAllowedHosts, AllowedHosts } from './hosts';

/** The shortest static token accepted, as for the relay's other secrets. */
export const MIN_TOKEN_LENGTH = 32;

/** The annotation the catalog sets on every entity: the root location of the tree that brought it in. */
export const ORIGIN_LOCATION = 'backstage.io/managed-by-origin-location';
/** The annotation the catalog sets on every entity: the location that emitted it (a nested Location's own target). */
export const MANAGED_BY_LOCATION = 'backstage.io/managed-by-location';
/** The annotation the catalog sets on an entity whose location no longer emits it. */
export const ORPHAN = 'backstage.io/orphan';

/**
 * Which catalog entities may take part in a decision. Locations are required: an entity is trusted when its origin
 * location is one of `locations` and the location that emitted it is one of `locations` or `subLocations` (so a
 * Location entity inside a trusted file cannot pull in a file nobody listed). `namespaces`, when given, only narrow
 * that further: a namespace is chosen by whoever writes the entity, so it is never a trust boundary alone.
 */
export interface TrustRule {
  locations: string[];
  subLocations: string[];
  namespaces: string[];
}

/** Whose memberships are believed: only the group's own `spec.members`, or the user's `spec.memberOf` too. */
export type MembershipSource = 'group' | 'either';

/** Who may read everyone's sessions, besides holding the permission: user and group entity references. */
export interface ReadAll {
  users: string[];
  groups: string[];
}

export interface AccessSettings {
  /** The relay's static token, trimmed; undefined when unusable (then every relay request is 503). */
  relayToken?: string;
  servers: TrustRule;
  people: TrustRule;
  membershipFrom: MembershipSource;
  /** Undefined: every host is allowed. */
  allowedHosts?: AllowedHosts;
  allowChosenPorts: boolean;
  readAll: ReadAll;
  /** Why the service refuses everything; empty when it is configured. */
  problems: string[];
  /** Settings left out (logged as warnings); the service works without them. */
  warnings: string[];
}

function list(config: Config | undefined, key: string): string[] {
  return (config?.getOptionalStringArray(key) ?? []).map(value => value.trim()).filter(value => value.length > 0);
}

function lowerAll(values: string[]): string[] {
  return values.map(value => value.toLocaleLowerCase('en-US'));
}

function trustRule(config: Config | undefined, key: string, problems: string[]): TrustRule {
  const rule = {
    locations: list(config, `${key}.locations`),
    subLocations: list(config, `${key}.subLocations`),
    namespaces: lowerAll(list(config, `${key}.namespaces`)),
  };
  if (rule.locations.length === 0) {
    problems.push(
      rule.namespaces.length > 0
        ? `shellsetuAccess.${key} names namespaces but no locations: a namespace is chosen by whoever writes the entity, so it cannot be trusted alone`
        : `shellsetuAccess.${key}.locations is not set: nothing is trusted`,
    );
  }
  return rule;
}

/** Reads `shellsetuAccess`. Never throws for a missing setting: it is reported in `problems` and fails closed. */
export function readSettings(root: Config): AccessSettings {
  const config = root.getOptionalConfig('shellsetuAccess');
  const problems: string[] = [];
  const warnings: string[] = [];
  const token = config?.getOptionalString('relayToken')?.trim();
  if (!token || token.length < MIN_TOKEN_LENGTH) {
    problems.push(`shellsetuAccess.relayToken is not set or is shorter than ${MIN_TOKEN_LENGTH} characters`);
  }
  const servers = trustRule(config, 'trust.servers', problems);
  const people = trustRule(config, 'trust.people', problems);
  const membership = config?.getOptionalString('trust.people.membershipFrom') ?? 'group';
  if (membership !== 'group' && membership !== 'either') {
    problems.push(`shellsetuAccess.trust.people.membershipFrom is "${membership}", not "group" or "either"`);
  }
  let allowedHosts: AllowedHosts | undefined;
  const hosts = config?.getOptionalStringArray('allowedHosts');
  if (hosts !== undefined) {
    const parsed = parseAllowedHosts(hosts);
    if (parsed.invalid.length > 0) problems.push(`shellsetuAccess.allowedHosts has entries that are neither a CIDR nor a host name: ${parsed.invalid.join(', ')}`);
    allowedHosts = parsed.allowed;
  }
  return {
    relayToken: token && token.length >= MIN_TOKEN_LENGTH ? token : undefined,
    servers,
    people,
    membershipFrom: membership === 'either' ? 'either' : 'group',
    allowedHosts,
    allowChosenPorts: config?.getOptionalBoolean('allowChosenPorts') ?? false,
    readAll: { users: readAllRefs(config, 'user', problems, warnings), groups: readAllRefs(config, 'group', problems, warnings) },
    problems,
    warnings,
  };
}

/**
 * readAll.users or readAll.groups as canonical lower-case entity references ("ada" is user:default/ada). An entry
 * that is not a reference of that kind is dropped with a warning: it grants nothing, and it does not stop SSH access.
 * An empty entry is a configuration problem (a list with a hole in it is likely a broken template).
 */
function readAllRefs(config: Config | undefined, kind: 'user' | 'group', problems: string[], warnings: string[]): string[] {
  const key = `readAll.${kind}s`;
  const entries = config?.getOptionalStringArray(key) ?? [];
  if (entries.some(entry => entry.trim() === '')) problems.push(`shellsetuAccess.${key} has an empty entry`);
  return refs(entries.map(entry => entry.trim()).filter(entry => entry !== ''), kind, key, warnings);
}

/**
 * Entity references in canonical lower-case form; an entry that is not a reference of that kind is left out, with a
 * message in `rejected` naming it.
 */
export function refs(entries: string[], kind: 'user' | 'group', key: string, rejected: string[]): string[] {
  const out: string[] = [];
  for (const entry of entries) {
    try {
      const ref = parseEntityRef(entry, { defaultKind: kind, defaultNamespace: 'default' });
      if (ref.kind.toLocaleLowerCase('en-US') !== kind) throw new Error(`not a ${kind}`);
      out.push(stringifyEntityRef(ref).toLocaleLowerCase('en-US'));
    } catch {
      rejected.push(`shellsetuAccess.${key} has "${entry}", which is not a ${kind} entity reference: ignored, it grants nothing`);
    }
  }
  return out;
}

/** Whether the entity comes from where the rule trusts. Fails closed on a rule without locations. */
export function trusted(entity: Entity, rule: TrustRule): boolean {
  if (rule.locations.length === 0) return false;
  const annotations = entity.metadata.annotations ?? {};
  const origin = annotations[ORIGIN_LOCATION];
  const emitter = annotations[MANAGED_BY_LOCATION];
  if (typeof origin !== 'string' || !rule.locations.includes(origin)) return false;
  if (typeof emitter !== 'string' || !(rule.locations.includes(emitter) || rule.subLocations.includes(emitter))) return false;
  if (rule.namespaces.length > 0 && !rule.namespaces.includes((entity.metadata.namespace ?? 'default').toLocaleLowerCase('en-US'))) return false;
  return true;
}

/** An entity whose location no longer emits it: it grants nothing. */
export function orphaned(entity: Entity): boolean {
  return entity.metadata.annotations?.[ORPHAN] === 'true';
}

/** Whether a server's host is one the operator allows (all, when allowedHosts is not set). */
export function hostPermitted(settings: AccessSettings, host: string): boolean {
  return settings.allowedHosts === undefined || hostAllowed(settings.allowedHosts, host);
}
