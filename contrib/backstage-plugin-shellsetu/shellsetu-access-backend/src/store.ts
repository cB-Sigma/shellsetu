import { Knex } from 'knex';
import { OpenSessionRequest } from './validate';

const TABLE = 'shellsetu_access_sessions';

/** The knex migrations of this plugin (migrations/), in their own table. */
export const MIGRATIONS_TABLE = 'shellsetu_access_knex_migrations';

/** A session the relay recorded with this service. */
export interface SessionRecord {
  sessionId: string;
  email: string;
  userRef: string;
  clientAddress: string;
  targetId: string;
  targetName: string;
  host: string;
  port: number;
  relayInstance: string;
  certificateSerial?: string;
  certificateFingerprint?: string;
  certificateVerified: boolean;
  clientKind?: string;
  state: 'OPEN' | 'ENDED';
  startedAt: string;
  lastSeenAt: string;
  endedAt?: string;
  endReason?: string;
  /** Set when this service asked the relay to cut the session. */
  cutAt?: string;
  cutReason?: string;
  bytesToServer?: number;
  bytesToBrowser?: number;
}

/** No report from any relay for this long: the session is treated as ended (docs/ACCESS_SERVICE.md). */
export const SILENCE_LIMIT_MS = 2 * 60 * 1000;

/** The largest page a reader may ask for. */
export const MAX_PAGE = 100;

type Row = Record<string, any>;

function optional<T>(value: T | null | undefined): T | undefined {
  return value === null || value === undefined ? undefined : value;
}

function fromRow(row: Row): SessionRecord {
  return {
    sessionId: row.session_id,
    email: row.email,
    userRef: row.user_ref,
    clientAddress: row.client_address,
    targetId: row.target_id,
    targetName: row.target_name,
    host: row.host,
    port: Number(row.port),
    relayInstance: row.relay_instance,
    certificateSerial: optional(row.certificate_serial),
    certificateFingerprint: optional(row.certificate_fingerprint),
    certificateVerified: Boolean(row.certificate_verified),
    clientKind: optional(row.client_kind),
    state: row.state,
    startedAt: row.started_at,
    lastSeenAt: row.last_seen_at,
    endedAt: optional(row.ended_at),
    endReason: optional(row.end_reason),
    cutAt: optional(row.cut_at),
    cutReason: optional(row.cut_reason),
    bytesToServer: row.bytes_to_server === null || row.bytes_to_server === undefined ? undefined : Number(row.bytes_to_server),
    bytesToBrowser: row.bytes_to_browser === null || row.bytes_to_browser === undefined ? undefined : Number(row.bytes_to_browser),
  };
}

/** One page of sessions, newest first. */
export interface Page {
  items: SessionRecord[];
  total: number;
}

/** What a reader may see: all sessions, or only one person's. */
export interface PageQuery {
  limit: number;
  offset: number;
  /** Only this person's sessions (a user entity reference); undefined for everyone's. */
  onlyUser?: string;
}

/** The record of sessions, in the plugin's own database. Nothing is deleted: retention is the operator's choice. */
export class SessionStore {
  constructor(private readonly db: Knex, private readonly now: () => Date = () => new Date()) {}

  async get(sessionId: string): Promise<SessionRecord | undefined> {
    const row = await this.db(TABLE).where({ session_id: sessionId }).first();
    return row ? fromRow(row) : undefined;
  }

  /** The sessions among these IDs that are recorded, in one query. */
  async getMany(sessionIds: string[]): Promise<Map<string, SessionRecord>> {
    const found = new Map<string, SessionRecord>();
    if (sessionIds.length === 0) return found;
    const rows = await this.db(TABLE).whereIn('session_id', sessionIds);
    for (const row of rows) found.set(row.session_id, fromRow(row));
    return found;
  }

  /**
   * Records a session as open, or finds the one already recorded under this ID. `conflict` is true when the stored
   * record is not this same report (another person, device, server, relay or port, or a session already ended): the
   * relay must then be refused. Decided by comparing the stored row, so it holds on every database (MySQL has no
   * RETURNING) and when two reports race.
   */
  async open(request: OpenSessionRequest, who: { userRef: string }, server: { name: string; host: string }): Promise<{ record: SessionRecord; conflict: boolean }> {
    const now = this.now().toISOString();
    await this.db(TABLE)
      .insert({
        session_id: request.sessionId,
        email: request.email,
        user_ref: who.userRef,
        client_address: request.clientAddress,
        target_id: request.targetId,
        target_name: server.name,
        host: server.host,
        port: request.port,
        relay_instance: request.relayInstance,
        certificate_serial: request.certificateSerial ?? null,
        certificate_fingerprint: request.certificateFingerprint ?? null,
        certificate_verified: request.certificateVerified === true,
        client_kind: request.clientKind ?? null,
        state: 'OPEN',
        started_at: now,
        last_seen_at: now,
      })
      .onConflict('session_id')
      .ignore();
    const record = await this.get(request.sessionId);
    if (!record) throw new Error('the session could not be recorded');
    const same =
      record.email === request.email &&
      record.userRef === who.userRef &&
      record.clientAddress === request.clientAddress &&
      record.targetId === request.targetId &&
      record.host === server.host &&
      record.relayInstance === request.relayInstance &&
      record.port === request.port &&
      record.state === 'OPEN';
    return { record, conflict: !same };
  }

  /** The first close reported for a session is kept; later ones change nothing. */
  async close(sessionId: string, reason: string, bytesToServer: number, bytesToBrowser: number, relayInstance: string): Promise<void> {
    await this.db(TABLE)
      .where({ session_id: sessionId, state: 'OPEN', relay_instance: relayInstance })
      .update({ state: 'ENDED', ended_at: this.now().toISOString(), end_reason: reason, bytes_to_server: bytesToServer, bytes_to_browser: bytesToBrowser });
  }

  async seen(sessionIds: string[]): Promise<void> {
    if (sessionIds.length === 0) return;
    await this.db(TABLE).whereIn('session_id', sessionIds).andWhere({ state: 'OPEN' }).update({ last_seen_at: this.now().toISOString() });
  }

  async markCut(sessionId: string, reason: string): Promise<void> {
    await this.db(TABLE).where({ session_id: sessionId, state: 'OPEN' }).whereNull('cut_at').update({ cut_at: this.now().toISOString(), cut_reason: reason });
  }

  /** Ends the open sessions no relay has reported for SILENCE_LIMIT_MS. */
  async endSilent(): Promise<void> {
    const now = this.now();
    const limit = new Date(now.getTime() - SILENCE_LIMIT_MS).toISOString();
    await this.db(TABLE).where({ state: 'OPEN' }).andWhere('last_seen_at', '<', limit).update({ state: 'ENDED', ended_at: now.toISOString(), end_reason: 'TIMEOUT' });
  }

  private async page(where: Record<string, string>, query: PageQuery): Promise<Page> {
    const base = () => {
      const builder = this.db(TABLE).where(where);
      if (query.onlyUser !== undefined) builder.andWhere({ user_ref: query.onlyUser });
      return builder;
    };
    const [{ count }] = await base().count({ count: '*' });
    const rows = await base()
      .orderBy([{ column: 'started_at', order: 'desc' }, { column: 'session_id', order: 'asc' }])
      .limit(Math.min(Math.max(query.limit, 1), MAX_PAGE))
      .offset(Math.max(query.offset, 0));
    return { items: rows.map(fromRow), total: Number(count) };
  }

  forTarget(targetId: string, query: PageQuery): Promise<Page> {
    return this.page({ target_id: targetId }, query);
  }

  forUser(userRef: string, query: PageQuery): Promise<Page> {
    return this.page({ user_ref: userRef }, query);
  }
}
