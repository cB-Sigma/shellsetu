import { Knex } from 'knex';
import { mergeSession, SessionRow, ShellSetuEvent } from './event';

const EVENTS = 'shellsetu_events';
const SESSIONS = 'shellsetu_sessions';

/** The knex migrations of this plugin (migrations/), in their own table. */
export const MIGRATIONS_TABLE = 'shellsetu_knex_migrations';

/** The largest page a reader may ask for. */
export const MAX_PAGE = 100;

export interface PageQuery {
  limit: number;
  offset: number;
  /** Only sessions or certificates of this person (the relay's user claim, compared in lower case). */
  onlyUser?: string;
  /** Only this certificate serial. */
  serial?: string;
}

export interface Page<T> {
  items: T[];
  total: number;
}

export type Added = 'added' | 'repeat' | 'conflict';

function lower(text: unknown): string | null {
  return typeof text === 'string' ? text.replace(/[A-Z]/g, letter => letter.toLowerCase()) : null;
}

/** Keeps the events in the plugin's own database, one row per event id, and one row per session. */
export class EventStore {
  constructor(private readonly db: Knex, private readonly now: () => Date = () => new Date()) {}

  /**
   * Stores an event. A retry of the same event (same id and the same body) is a repeat and changes nothing; the same
   * id with another body is a conflict and is not stored. Decided by comparing the stored row, so it holds on every
   * database (MySQL has no RETURNING) and when two deliveries race.
   */
  async add(event: ShellSetuEvent): Promise<Added> {
    const payload = JSON.stringify(event);
    const certificate = (event.certificate ?? (event.session?.certificate as Record<string, unknown> | undefined)) as { serial?: string } | undefined;
    await this.db(EVENTS)
      .insert({
        id: event.id,
        type: event.type,
        time: event.time,
        session_id: event.session?.id ?? null,
        certificate_serial: certificate?.serial ?? null,
        user: lower(event.certificate?.user ?? event.session?.user),
        payload,
        received_at: this.now().toISOString(),
      })
      .onConflict('id')
      .ignore();
    const stored = await this.db(EVENTS).where({ id: event.id }).first();
    if (!stored || stored.payload !== payload) return 'conflict';
    if (event.session && (event.type === 'session.opened' || event.type === 'session.closed')) {
      await this.mergeInto(event);
    }
    return 'added';
  }

  /** Puts a session event into its session's row (idempotent: the same event again writes the same row). */
  private async mergeInto(event: ShellSetuEvent): Promise<void> {
    const session = event.session!;
    const column = event.type === 'session.opened' ? 'opened' : 'closed';
    await this.db.transaction(async tx => {
      const existing = await tx(SESSIONS).where({ session_id: session.id }).first();
      const stored = (text: string | null | undefined) => (text ? JSON.parse(text) : undefined);
      const opened = column === 'opened' ? session : stored(existing?.opened);
      const closed = column === 'closed' ? session : stored(existing?.closed);
      const merged = mergeSession(opened, closed);
      const row = {
        opened: opened ? JSON.stringify(opened) : null,
        closed: closed ? JSON.stringify(closed) : null,
        state: merged.state,
        start: typeof merged.start === 'string' ? merged.start : event.time,
        user: lower(merged.user),
        certificate_serial: (merged.certificate as { serial?: string } | undefined)?.serial ?? null,
      };
      if (existing) await tx(SESSIONS).where({ session_id: session.id }).update(row);
      else {
        // Two events of one session may race here: the row the other inserted keeps its own event's column, and only
        // this event's column (and, for a close, the state) is written over it.
        const columns = column === 'opened' ? ['opened', 'start', 'user', 'certificate_serial'] : ['closed', 'state', 'start', 'user', 'certificate_serial'];
        await tx(SESSIONS).insert({ session_id: session.id, ...row }).onConflict('session_id').merge(columns);
      }
    });
  }

  /** Sessions, newest first, one page at a time. */
  async sessions(query: PageQuery): Promise<Page<SessionRow>> {
    const base = () => {
      const builder = this.db(SESSIONS);
      if (query.onlyUser !== undefined) builder.where({ user: lower(query.onlyUser) });
      if (query.serial !== undefined) builder.where({ certificate_serial: query.serial });
      return builder;
    };
    const [{ count }] = await base().count({ count: '*' });
    const rows = await base()
      .orderBy([{ column: 'start', order: 'desc' }, { column: 'session_id', order: 'asc' }])
      .limit(Math.min(Math.max(query.limit, 1), MAX_PAGE))
      .offset(Math.max(query.offset, 0));
    return {
      items: rows.map(row => mergeSession(row.opened ? JSON.parse(row.opened) : undefined, row.closed ? JSON.parse(row.closed) : undefined)),
      total: Number(count),
    };
  }

  /** certificate.issued events, newest first, one page at a time. */
  async certificates(query: PageQuery): Promise<Page<Record<string, unknown> & { time: string }>> {
    const base = () => {
      const builder = this.db(EVENTS).where({ type: 'certificate.issued' });
      if (query.onlyUser !== undefined) builder.where({ user: lower(query.onlyUser) });
      if (query.serial !== undefined) builder.where({ certificate_serial: query.serial });
      return builder;
    };
    const [{ count }] = await base().count({ count: '*' });
    const rows = await base()
      .orderBy([{ column: 'time', order: 'desc' }, { column: 'id', order: 'asc' }])
      .limit(Math.min(Math.max(query.limit, 1), MAX_PAGE))
      .offset(Math.max(query.offset, 0));
    return { items: rows.map(row => ({ ...(JSON.parse(row.payload).certificate ?? {}), time: row.time as string })), total: Number(count) };
  }
}
