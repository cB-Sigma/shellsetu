import { useEffect, useRef, useState } from 'react';
import {
  Content,
  InfoCard,
  StatusAborted,
  StatusOK,
  StatusRunning,
  Table,
  TableColumn,
  WarningPanel,
} from '@backstage/core-components';
import { fetchApiRef, useApi } from '@backstage/frontend-plugin-api';
import { useEntity } from '@backstage/plugin-catalog-react';
import { clock, duration, verification, when } from '../format';
import { Page } from '../types';

/** A session as the access service recorded it. */
interface AccessSession {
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
  certificateVerified: boolean;
  clientKind?: string;
  state: 'OPEN' | 'ENDED';
  startedAt: string;
  endedAt?: string;
  endReason?: string;
  cutAt?: string;
  cutReason?: string;
}

interface Person {
  ref: string;
  name: string;
  email?: string;
  via: string[];
}

interface ServerAccess {
  /** Absent when the entity is not a server the access service would grant (not trusted, orphaned, ...). */
  server?: { id: string; name: string; host: string; port: number; owner: string; groups: string[] };
  people: Person[];
  sessions: Page<AccessSession>;
  scope: 'all' | 'own';
}

const small = { fontSize: 12, opacity: 0.75, whiteSpace: 'nowrap' } as const;
const mono = { fontFamily: 'monospace', whiteSpace: 'nowrap' } as const;

/** What the tab shows when the access service is not installed: nothing breaks, it says so. */
const NOT_INSTALLED = 'not-installed';

/** Reads one of the access service's read routes every few seconds. */
function usePolled<T>(path: string, page: { limit: number; offset: number }, every = 4000): { value?: T; error?: Error | typeof NOT_INSTALLED } {
  const { fetch } = useApi(fetchApiRef);
  const [state, setState] = useState<{ value?: T; error?: Error | typeof NOT_INSTALLED }>({});
  useEffect(() => {
    let stopped = false;
    const load = async () => {
      try {
        const response = await fetch(`plugin://shellsetu-access/${path}?limit=${page.limit}&offset=${page.offset}`);
        const body = await response.json().catch(() => undefined);
        // A 404 that is not the service's own answer: the backend plugin is not installed.
        if (response.status === 404 && body?.error !== 'NOT_FOUND') throw NOT_INSTALLED;
        if (response.status === 403) {
          if (!stopped) setState({ value: body as T });
          return;
        }
        if (!response.ok) throw new Error(`${response.status} ${response.statusText}`);
        if (!stopped) setState({ value: body as T });
      } catch (error) {
        if (!stopped) setState(previous => ({ ...previous, error: error as Error | typeof NOT_INSTALLED }));
      }
    };
    load();
    const timer = setInterval(load, every);
    return () => {
      stopped = true;
      clearInterval(timer);
    };
  }, [fetch, path, page.limit, page.offset, every]);
  return state;
}

function useNow(every = 1000): number {
  const [now, setNow] = useState(Date.now());
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), every);
    return () => clearInterval(timer);
  }, [every]);
  return now;
}

/** "team-web" for "group:default/team-web". */
const shortRef = (ref: string) => ref.replace(/^[a-z]+:default\//, '');

function State({ session }: { session: AccessSession }) {
  if (session.state === 'OPEN' && session.cutAt) return <StatusAborted>cutting · access withdrawn</StatusAborted>;
  if (session.state === 'OPEN') return <StatusRunning>live</StatusRunning>;
  const reason = session.cutAt ? 'access withdrawn' : (session.endReason ?? '').toLowerCase().replace(/_/g, ' ');
  return session.endReason === 'CLIENT_CLOSED' && !session.cutAt ? <StatusOK>ended · {reason}</StatusOK> : <StatusAborted>ended · {reason}</StatusAborted>;
}

function sessionColumns(now: number, show: 'who' | 'server'): TableColumn<AccessSession>[] {
  return [
    { title: 'State', render: row => <State session={row} /> },
    show === 'who'
      ? {
          title: 'Who',
          render: row => (
            <div style={{ whiteSpace: 'nowrap' }}>
              {row.email}
              <div style={small}>
                {shortRef(row.userRef)} · from {row.clientAddress}
                {row.clientKind ? ` · ${row.clientKind}` : ''}
              </div>
            </div>
          ),
        }
      : {
          title: 'Server',
          render: row => (
            <div style={{ whiteSpace: 'nowrap' }}>
              <strong>{row.targetName}</strong>
              <div style={{ ...mono, ...small }}>{row.port !== 22 ? `${row.host}:${row.port}` : row.host}</div>
            </div>
          ),
        },
    {
      title: 'Started · duration',
      render: row => (
        <div style={{ whiteSpace: 'nowrap' }} title={when(row.startedAt)}>
          {clock(row.startedAt)}
          <div style={small}>{duration(row.startedAt, row.endedAt, now)}</div>
        </div>
      ),
    },
    {
      title: 'Certificate serial',
      render: row =>
        row.certificateSerial ? (
          <div>
            <span style={mono}>{row.certificateSerial}</span>
            <div style={small}>{verification(row.certificateVerified)}</div>
          </div>
        ) : (
          <span style={small}>none</span>
        ),
    },
    { title: 'Relay', render: row => <span style={small}>{row.relayInstance}</span> },
  ];
}

function Unavailable({ error }: { error: Error | typeof NOT_INSTALLED }) {
  if (error === NOT_INSTALLED) {
    return <InfoCard title="SSH access">The ShellSetu access service (shellsetu-access backend plugin) is not installed in this Backstage.</InfoCard>;
  }
  return <WarningPanel title="The access service could not be read" message={error.message} />;
}

/** A table of sessions that loads one page at a time from a read route, and reloads it every few seconds. */
function SessionsTable(props: { path: string; title: (live: number) => string; show: 'who' | 'server'; pageSize: number; pick: (body: any) => Page<AccessSession> }) {
  const { fetch } = useApi(fetchApiRef);
  const now = useNow();
  const [live, setLive] = useState(0);
  const tableRef = useRef<{ onQueryChange?: () => void }>();
  useEffect(() => {
    const timer = setInterval(() => tableRef.current?.onQueryChange?.(), 4000);
    return () => clearInterval(timer);
  }, []);
  return (
    <Table<AccessSession>
      tableRef={tableRef}
      title={props.title(live)}
      options={{ paging: true, pageSize: props.pageSize, pageSizeOptions: [5, 10, 25, 50], search: false, padding: 'dense' }}
      columns={sessionColumns(now, props.show)}
      data={async query => {
        const response = await fetch(`plugin://shellsetu-access/${props.path}?limit=${query.pageSize}&offset=${query.page * query.pageSize}`);
        if (!response.ok) return { data: [], page: 0, totalCount: 0 };
        const page = props.pick(await response.json());
        setLive(page.items.filter(item => item.state === 'OPEN').length);
        return { data: page.items, page: query.page, totalCount: page.total };
      }}
    />
  );
}

/** The "SSH access" tab of an ssh-server Resource: who may open it, and its live and past sessions. */
export const ServerAccessContent = () => {
  const { entity } = useEntity();
  const path = `servers/${encodeURIComponent(entity.metadata.namespace ?? 'default')}/${encodeURIComponent(entity.metadata.name)}`;
  // The server and who may open it; the sessions are paged by their own table.
  const { value, error } = usePolled<ServerAccess>(path, { limit: 1, offset: 0 });
  if (error && !value) return <Content><Unavailable error={error} /></Content>;
  const people: TableColumn<Person>[] = [
    { title: 'Person', render: row => <div style={{ whiteSpace: 'nowrap' }}><strong>{row.name}</strong><div style={small}>{row.email}</div></div> },
    { title: 'Through', render: row => row.via.map(shortRef).join(', ') },
  ];
  return (
    <Content>
      {value && !value.server && (
        <WarningPanel title="Not a server ShellSetu will open" message="The access service does not trust this entity, or its address is missing, malformed or outside the allowed hosts: it grants nobody access." />
      )}
      {value?.server && (
        <InfoCard title="How ShellSetu reaches it">
          <div>
            Address <code>{value.server.port !== 22 ? `${value.server.host}:${value.server.port}` : value.server.host}</code> · owned by <strong>{shortRef(value.server.owner)}</strong>
            {value.server.groups.length > 1 && <> · also open to {value.server.groups.slice(1).map(shortRef).join(', ')}</>}
          </div>
          <div style={small}>Members of these groups may open it through ShellSetu; everyone else is refused. Decided by the access service on every request, from the catalog.</div>
        </InfoCard>
      )}
      <div style={{ height: 16 }} />
      <Table<Person> title={`Who may open it · ${value?.people.length ?? 0}`} options={{ paging: false, search: false, padding: 'dense' }} columns={people} data={value?.people ?? []} />
      <div style={{ height: 16 }} />
      {value?.scope === 'own' && <InfoCard>You see your own sessions on this server only. Reading everyone&apos;s is configured in <code>shellsetuAccess.readAll</code>.</InfoCard>}
      <SessionsTable path={path} title={live => `Sessions · ${live} live`} show="who" pageSize={5} pick={body => body.sessions} />
    </Content>
  );
};

/** The "SSH sessions" tab of a User: the sessions the access service recorded for them. */
export const UserSessionsContent = () => {
  const { entity } = useEntity();
  const path = `users/${encodeURIComponent(entity.metadata.namespace ?? 'default')}/${encodeURIComponent(entity.metadata.name)}/sessions`;
  const { value, error } = usePolled<{ sessions?: Page<AccessSession>; error?: string }>(path, { limit: 1, offset: 0 }, 15000);
  if (error && !value) return <Content><Unavailable error={error} /></Content>;
  if (value?.error === 'NOT_ALLOWED') {
    return (
      <Content>
        <InfoCard title="SSH sessions">You can see your own sessions only. Reading other people&apos;s is configured in <code>shellsetuAccess.readAll</code>.</InfoCard>
      </Content>
    );
  }
  return (
    <Content>
      <SessionsTable path={path} title={live => `SSH sessions through ShellSetu · ${live} live`} show="server" pageSize={10} pick={body => body.sessions} />
    </Content>
  );
};
