import {
  Entity,
  parseEntityRef,
  RELATION_MEMBER_OF,
  RELATION_OWNED_BY,
  stringifyEntityRef,
} from '@backstage/catalog-model';
import { canonicalIp } from './hosts';

/**
 * The access rule, kept free of I/O so that it can be tested on its own.
 *
 * A server is a catalog `Resource` with `spec.type: ssh-server` and the annotation `shellsetu.io/host` (optionally
 * `shellsetu.io/port`). A person may open it when the catalog `User` with their e-mail address is a direct member of
 * the group that owns it, or of a group named in `shellsetu.io/access-groups`. Everything else is refused: an
 * unknown or ambiguous person, a server with a missing or malformed address, an owner that is not a group.
 */

export const SERVER_TYPE = 'ssh-server';
export const ANNOTATION_HOST = 'shellsetu.io/host';
export const ANNOTATION_PORT = 'shellsetu.io/port';
export const ANNOTATION_ACCESS_GROUPS = 'shellsetu.io/access-groups';

/** A server the relay may be told about. */
export interface Server {
  /** The relay's targetId: the entity reference, e.g. resource:default/web-1. */
  id: string;
  name: string;
  host: string;
  /** 1 to 65535; 22 when the annotation is absent. */
  port: number;
  /** The groups whose direct members may open it: its owner and its access groups (group entity references). */
  groups: string[];
  owner: string;
}

/** The longest target ID the API allows. */
const MAX_TARGET_ID = 128;

/** A DNS name: labels of letters, digits and hyphens, not starting or ending with a hyphen, at most 253 in all. */
const DNS_NAME = /^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.?$/;

/** A host the relay can dial: an IP address (no zone) or a DNS name. */
export function validHost(host: unknown): host is string {
  if (typeof host !== 'string' || host.length === 0 || host.length > 253 || host.includes('%')) return false;
  if (canonicalIp(host) !== undefined) return true;
  return DNS_NAME.test(host) && !/^[0-9.]+$/.test(host);
}

/** The port annotation: absent is 22; otherwise a plain decimal 1 to 65535, or undefined when malformed. */
export function parsePort(value: unknown): number | undefined {
  if (value === undefined) return 22;
  if (typeof value !== 'string' || !/^[1-9][0-9]{0,4}$/.test(value)) return undefined;
  const port = Number(value);
  return port <= 65535 ? port : undefined;
}

/** Where a server is, read leniently: what a relay could be pointed at, even if the entity is otherwise refused. */
export interface Endpoint {
  id: string;
  host: string;
  port: number;
}

/**
 * The host and port of every ssh-server Resource that has a usable host and a port of digits from 1 to 65535
 * (leading zeros accepted), whether or not it is trusted, owned by a group or otherwise valid: the set a chosen port
 * must stay out of.
 */
export function parseEndpoint(entity: Entity): Endpoint | undefined {
  if (entity.kind.toLocaleLowerCase('en-US') !== 'resource' || entity.spec?.type !== SERVER_TYPE) return undefined;
  const annotations = entity.metadata.annotations ?? {};
  const host = typeof annotations[ANNOTATION_HOST] === 'string' ? annotations[ANNOTATION_HOST].trim() : undefined;
  if (!validHost(host)) return undefined;
  const raw = annotations[ANNOTATION_PORT];
  let port = 22;
  if (raw !== undefined) {
    if (typeof raw !== 'string' || !/^\s*[0-9]{1,6}\s*$/.test(raw)) return undefined;
    port = Number(raw.trim());
    if (port < 1 || port > 65535) return undefined;
  }
  return { id: stringifyEntityRef(entity), host, port };
}

/** A group entity reference in canonical form, or undefined when the text is not one. */
export function groupRef(text: string, defaultNamespace: string): string | undefined {
  try {
    const ref = parseEntityRef(text.trim(), { defaultKind: 'group', defaultNamespace });
    return ref.kind.toLocaleLowerCase('en-US') === 'group' ? stringifyEntityRef(ref).toLocaleLowerCase('en-US') : undefined;
  } catch {
    return undefined;
  }
}

/** The server an entity describes, or undefined when it is not one or is malformed (then it is never offered). */
export function parseServer(entity: Entity): Server | undefined {
  if (entity.kind.toLocaleLowerCase('en-US') !== 'resource' || entity.spec?.type !== SERVER_TYPE) return undefined;
  const annotations = entity.metadata.annotations ?? {};
  const host = annotations[ANNOTATION_HOST];
  const port = parsePort(annotations[ANNOTATION_PORT]);
  if (!validHost(host) || port === undefined) return undefined;
  const id = stringifyEntityRef(entity);
  if (id.length > MAX_TARGET_ID || id.startsWith('addr:')) return undefined;
  const namespace = entity.metadata.namespace ?? 'default';
  // The owner, as the catalog resolved it; only a group grants access.
  const owners = (entity.relations ?? [])
    .filter(relation => relation.type === RELATION_OWNED_BY)
    .map(relation => groupRef(relation.targetRef, namespace))
    .filter((ref): ref is string => ref !== undefined);
  if (owners.length !== 1) return undefined;
  const extra = (annotations[ANNOTATION_ACCESS_GROUPS] ?? '')
    .split(',')
    .map(text => text.trim())
    .filter(text => text.length > 0)
    .map(text => groupRef(text, namespace))
    .filter((ref): ref is string => ref !== undefined);
  return {
    id,
    name: entity.metadata.title?.trim() || entity.metadata.name,
    host,
    port,
    owner: owners[0],
    groups: [...new Set([owners[0], ...extra])],
  };
}

/** ASCII-only lower case: e-mail addresses are compared without Unicode case folding, so look-alikes stay apart. */
export function asciiLower(text: string): string {
  return text.replace(/[A-Z]/g, letter => letter.toLowerCase());
}

/** A person as the catalog knows them. */
export interface Person {
  ref: string;
  email: string;
  /** The groups they are a direct member of (group entity references). */
  groups: Set<string>;
}

/**
 * The one catalog User whose spec.profile.email is this address (ASCII letter case aside), or undefined when there
 * is none or more than one: an ambiguous address identifies nobody.
 */
export function findPerson(users: Entity[], email: string): Person | undefined {
  // The relay's user claim must be an e-mail address to name anyone: exactly one @, with text on both sides.
  const parts = email.split('@');
  if (parts.length !== 2 || parts[0] === '' || parts[1] === '') return undefined;
  const wanted = asciiLower(email);
  const matches = users.filter(user => {
    const address = (user.spec as { profile?: { email?: unknown } } | undefined)?.profile?.email;
    return user.kind.toLocaleLowerCase('en-US') === 'user' && typeof address === 'string' && asciiLower(address) === wanted;
  });
  if (matches.length !== 1) return undefined;
  const user = matches[0];
  const namespace = user.metadata.namespace ?? 'default';
  const groups = new Set(
    (user.relations ?? [])
      .filter(relation => relation.type === RELATION_MEMBER_OF)
      .map(relation => groupRef(relation.targetRef, namespace))
      .filter((ref): ref is string => ref !== undefined),
  );
  return { ref: stringifyEntityRef(user).toLocaleLowerCase('en-US'), email: wanted, groups };
}

/** Whether the person may open the server: a direct member of one of its groups. */
export function mayOpen(person: Person | undefined, server: Server | undefined): boolean {
  if (!person || !server) return false;
  return server.groups.some(group => person.groups.has(group));
}

/** The servers, in name order, that the person may open. */
export function allowedServers(person: Person | undefined, servers: Server[]): Server[] {
  return servers.filter(server => mayOpen(person, server)).sort((a, b) => a.name.localeCompare(b.name) || a.id.localeCompare(b.id));
}
