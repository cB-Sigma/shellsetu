import { AuthService, BackstageCredentials } from '@backstage/backend-plugin-api';
import { Entity, parseEntityRef, RELATION_MEMBER_OF, stringifyEntityRef } from '@backstage/catalog-model';
import { CatalogService } from '@backstage/plugin-catalog-node';
import { Endpoint, findPerson, groupRef, parseEndpoint, parseServer, Person, SERVER_TYPE, Server } from './rule';
import { AccessSettings, hostPermitted, orphaned, trusted } from './settings';

/** The catalog as the access decisions see it. */
export interface Catalog {
  /** Servers that may grant access (trusted, not orphaned, host allowed, well formed), and every usable endpoint. */
  servers(): Promise<{ servers: Server[]; endpoints: Endpoint[] }>;
  /** The one trusted person with this address, with their trusted groups only, or undefined. */
  person(email: string): Promise<Person | undefined>;
  /** For the read routes, with the reader's own credentials: catalog permissions apply. */
  entity(ref: string, credentials: BackstageCredentials): Promise<Entity | undefined>;
  /**
   * The users that are members of a group by the access rule (a trusted group, a trusted user, the membership stated
   * by the group, or by either side with membershipFrom "either"), as the reader may see them.
   */
  members(group: string, credentials: BackstageCredentials): Promise<Entity[]>;
  /** Which of these groups the user (an entity reference) is a member of, by the same rule as access. */
  groupsOf(userRef: string, groups: string[]): Promise<Set<string>>;
}

const USER_FIELDS = ['kind', 'metadata.name', 'metadata.namespace', 'metadata.title', 'metadata.annotations', 'spec.profile', 'relations'];
const SERVER_FIELDS = ['kind', 'metadata', 'spec.type', 'relations'];
const GROUP_FIELDS = ['kind', 'metadata.name', 'metadata.namespace', 'metadata.annotations', 'spec.members'];

/** The Backstage catalog, filtered by the trust settings. Every question reads it afresh. */
export class CatalogDirectory implements Catalog {
  constructor(
    private readonly catalog: CatalogService,
    private readonly auth: AuthService,
    private readonly settings: AccessSettings,
  ) {}

  private async own() {
    return { credentials: await this.auth.getOwnServiceCredentials() };
  }

  async servers(): Promise<{ servers: Server[]; endpoints: Endpoint[] }> {
    const { items } = await this.catalog.getEntities({ filter: { kind: 'Resource', 'spec.type': SERVER_TYPE }, fields: SERVER_FIELDS }, await this.own());
    return serversFrom(items, this.settings);
  }

  async person(email: string): Promise<Person | undefined> {
    const { items } = await this.catalog.getEntities({ filter: { kind: 'User', 'spec.profile.email': email }, fields: USER_FIELDS }, await this.own());
    const person = findPerson(items.filter(user => trusted(user, this.settings.people) && !orphaned(user)), email);
    if (!person || person.groups.size === 0) return person;
    return { ...person, groups: await this.kept(person.ref, person.groups, [...person.groups]) };
  }

  /**
   * The groups among `refs` that make the user a member: the group must be trusted, present and not orphaned (a
   * relation to a group nobody trusted may come from that group's own untrusted spec.members), and, by default, must
   * list the user itself (a user record cannot add itself to a group). `claimed` are the groups the user's own
   * memberOf relations name, believed only with membershipFrom "either".
   */
  private async kept(userRef: string, claimed: Set<string>, refs: string[]): Promise<Set<string>> {
    const kept = new Set<string>();
    if (refs.length === 0) return kept;
    const { items: groups } = await this.catalog.getEntitiesByRefs({ entityRefs: refs, fields: GROUP_FIELDS }, await this.own());
    groups.forEach((group, index) => {
      if (!group || group.kind.toLocaleLowerCase('en-US') !== 'group' || !trusted(group, this.settings.people) || orphaned(group)) return;
      const listed = listsMember(group, userRef);
      if (listed || (this.settings.membershipFrom === 'either' && claimed.has(refs[index]))) kept.add(refs[index]);
    });
    return kept;
  }

  async groupsOf(userRef: string, groups: string[]): Promise<Set<string>> {
    const user = await this.catalog.getEntityByRef(userRef, await this.own());
    if (!user || user.kind.toLocaleLowerCase('en-US') !== 'user' || !trusted(user, this.settings.people) || orphaned(user)) return new Set();
    const claimed = new Set(
      (user.relations ?? []).filter(relation => relation.type === RELATION_MEMBER_OF).map(relation => relation.targetRef.toLocaleLowerCase('en-US')),
    );
    return this.kept(userRefOf(user), claimed, groups);
  }

  async entity(ref: string, credentials: BackstageCredentials): Promise<Entity | undefined> {
    return this.catalog.getEntityByRef(ref, { credentials });
  }

  async members(group: string, credentials: BackstageCredentials): Promise<Entity[]> {
    const { items } = await this.catalog.getEntities({ filter: { kind: 'User', [`relations.${RELATION_MEMBER_OF}`]: group }, fields: USER_FIELDS }, { credentials });
    // The same rule as access: a trusted group, a trusted user, listed by the group itself or (with "either") related.
    const entity = await this.catalog.getEntityByRef(group, await this.own());
    if (!entity || entity.kind.toLocaleLowerCase('en-US') !== 'group' || !trusted(entity, this.settings.people) || orphaned(entity)) return [];
    return items.filter(
      user => trusted(user, this.settings.people) && !orphaned(user) && (this.settings.membershipFrom === 'either' || listsMember(entity, userRefOf(user))),
    );
  }
}

/** The decision view of a list of ssh-server Resources. */
export function serversFrom(items: Entity[], settings: AccessSettings): { servers: Server[]; endpoints: Endpoint[] } {
  const endpoints = items.map(parseEndpoint).filter((endpoint): endpoint is Endpoint => endpoint !== undefined);
  const servers = items
    .filter(entity => trusted(entity, settings.servers) && !orphaned(entity))
    .map(parseServer)
    .filter((server): server is Server => server !== undefined && hostPermitted(settings, server.host));
  return { servers, endpoints };
}

/** Whether a group's spec.members names the user (references relative to the group's namespace, kind user). */
export function listsMember(group: Entity, userRef: string): boolean {
  const members = (group.spec as { members?: unknown } | undefined)?.members;
  if (!Array.isArray(members)) return false;
  const namespace = group.metadata.namespace ?? 'default';
  return members.some(member => {
    if (typeof member !== 'string') return false;
    try {
      return stringifyEntityRef(parseEntityRef(member, { defaultKind: 'user', defaultNamespace: namespace })).toLocaleLowerCase('en-US') === userRef;
    } catch {
      return false;
    }
  });
}

/** A user entity's reference, lower case, as the store keeps it. */
export function userRefOf(user: Entity): string {
  return stringifyEntityRef(user).toLocaleLowerCase('en-US');
}

export { groupRef };
