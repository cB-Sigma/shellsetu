import { useEffect, useRef, useState } from 'react';
import {
  Content,
  InfoCard,
  Link,
  StatusAborted,
  StatusOK,
  StatusRunning,
  Table,
  TableColumn,
  WarningPanel,
} from '@backstage/core-components';
import { configApiRef, useApi } from '@backstage/frontend-plugin-api';
import { useSearchParams } from 'react-router-dom';
import { bytes, clock, duration, endpoint, trailLink, verification, when } from '../format';
import { Certificate, Session } from '../types';
import { usePageFetcher } from './usePaged';

/** Why a session ended, in words (docs/WEBHOOKS.md, endReason). */
const END_REASONS: Record<string, string> = {
  CLIENT_CLOSED: 'closed by the person',
  SERVER_CLOSED: 'closed by the server',
  DISCONNECTED: 'cut: access withdrawn',
  RELAY_SHUTDOWN: 'relay stopped',
  ERROR: 'error',
  AGENT_MAX_SESSION: 'agent time limit',
};

const small = { fontSize: 12, opacity: 0.75, whiteSpace: 'nowrap' } as const;
const mono = { fontFamily: 'monospace', whiteSpace: 'nowrap' } as const;

/** A clock for the duration of open sessions. */
function useNow(every = 1000): number {
  const [now, setNow] = useState(Date.now());
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), every);
    return () => clearInterval(timer);
  }, [every]);
  return now;
}

/** Asks a remote table to load its current page again every few seconds. */
function useRefreshing(every = 5000) {
  const ref = useRef<{ onQueryChange?: () => void }>();
  useEffect(() => {
    const timer = setInterval(() => ref.current?.onQueryChange?.(), every);
    return () => clearInterval(timer);
  }, [every]);
  return ref;
}

function SessionState({ session }: { session: Session }) {
  if (session.state === 'open') return <StatusRunning>open</StatusRunning>;
  const reason = END_REASONS[session.endReason ?? ''] ?? session.endReason ?? 'unknown';
  const status = session.endReason === 'CLIENT_CLOSED' ? <StatusOK>closed</StatusOK> : <StatusAborted>ended</StatusAborted>;
  return (
    <div style={{ whiteSpace: 'nowrap' }}>
      {status}
      <div style={small}>{reason}</div>
    </div>
  );
}

export const SessionsPage = () => {
  const now = useNow();
  const [params] = useSearchParams();
  const serial = /^(0|[1-9][0-9]{0,19})$/.test(params.get('serial') ?? '') ? params.get('serial')! : undefined;
  const trailTemplate = useApi(configApiRef).getOptionalString('shellsetu.sessionTrailUrl');
  // What the backend says the reader may see: everyone's records, or only their own.
  const [scope, setScope] = useState<'all' | 'own'>();
  const fetchSessions = usePageFetcher<Session>('shellsetu');
  const fetchCertificates = usePageFetcher<Certificate>('shellsetu');
  const [error, setError] = useState<Error>();
  const [open, setOpen] = useState(0);
  const sessionsTable = useRefreshing();
  const certificatesTable = useRefreshing();

  const sessionColumns: TableColumn<Session>[] = [
    { title: 'State', render: row => <SessionState session={row} /> },
    {
      title: 'Who',
      render: row => (
        <div style={{ whiteSpace: 'nowrap' }}>
          {row.user ?? '—'}
          {(row.clientKind || row.credentialKind === 'agent') && (
            <div style={small}>
              {row.clientKind ?? 'browser'}
              {row.credentialKind ? ` · credential: ${row.credentialKind}` : ''}
            </div>
          )}
          {row.subject && <div style={small}>subject {row.subject}</div>}
        </div>
      ),
    },
    {
      title: 'Server',
      render: row => (
        <>
          <strong>{row.target.name}</strong>
          <div style={{ ...mono, ...small }}>
            {endpoint(row.target)}
            {row.personal ? ' · personal' : ''}
          </div>
          {row.dialAddress && row.dialAddress !== row.target.host && <div style={{ ...mono, ...small }}>dialled {row.dialAddress}</div>}
        </>
      ),
    },
    {
      title: 'Started · duration',
      render: row => (
        <div style={{ whiteSpace: 'nowrap' }} title={when(row.start)}>
          {clock(row.start)}
          <div style={small}>{duration(row.start, row.end, now)}</div>
        </div>
      ),
    },
    {
      title: 'Certificate serial',
      render: row =>
        row.certificate?.serial ? (
          <div>
            <span style={mono}>{row.certificate.serial}</span>
            <div style={small}>{row.certificate.verified ? '✓ ' : ''}{verification(row.certificate.verified)}</div>
          </div>
        ) : (
          <span style={small}>key or password</span>
        ),
    },
    {
      title: 'Traffic',
      render: row =>
        row.state === 'closed' ? (
          <div style={{ whiteSpace: 'nowrap' }}>
            ↑ {bytes(row.bytesToServer)}
            <div>↓ {bytes(row.bytesToBrowser)}</div>
          </div>
        ) : (
          ''
        ),
    },
    ...(trailTemplate
      ? [
          {
            title: 'Trail',
            render: (row: Session) => {
              const href = trailLink(trailTemplate, row, now);
              return href ? (
                <Link to={href} target="_blank" rel="noopener noreferrer" style={{ whiteSpace: 'nowrap' }}>
                  Logs ↗
                </Link>
              ) : null;
            },
          },
        ]
      : []),
  ];

  const certificateColumns: TableColumn<Certificate>[] = [
    { title: 'Issued', render: row => <span style={{ whiteSpace: 'nowrap' }} title={when(row.time)}>{clock(row.time)}</span> },
    { title: 'To', render: row => <span style={{ whiteSpace: 'nowrap' }}>{row.user}</span> },
    { title: 'Serial', render: row => <span style={mono}>{row.serial}</span> },
    {
      title: 'Key',
      render: row => (
        <span style={mono} title={row.fingerprint}>
          {row.fingerprint && row.fingerprint.length > 24 ? `${row.fingerprint.slice(0, 18)}…${row.fingerprint.slice(-6)}` : row.fingerprint}
        </span>
      ),
    },
    { title: 'Valid until', render: row => <span style={{ whiteSpace: 'nowrap' }} title={when(row.validBefore)}>{clock(row.validBefore)}</span> },
    { title: 'Issuer', field: 'issuer' },
  ];

  return (
    <Content>
      {error && <WarningPanel title="The ShellSetu backend could not be read" message={error.message} />}
      {scope === 'own' && (
        <InfoCard>
          You see your own sessions only. Reading everyone&apos;s is configured in <code>shellsetu.readAll</code> (and, with the permission
          framework, <code>shellsetu.sessions.read</code>).
        </InfoCard>
      )}
      {serial && (
        <InfoCard>
          Showing certificate serial <code>{serial}</code> only (from the relay's “Show logs” link). <Link to="?">Show everything</Link>
        </InfoCard>
      )}
      <Table<Session>
        tableRef={sessionsTable}
        title={`Sessions · ${open} open on this page`}
        options={{ paging: true, pageSize: 5, pageSizeOptions: [5, 10, 25, 50], search: false, padding: 'dense' }}
        columns={sessionColumns}
        data={query =>
          fetchSessions('sessions', { limit: query.pageSize, offset: query.page * query.pageSize, serial }).then(
            page => {
              setError(undefined);
              setScope(page.scope);
              setOpen(page.items.filter(item => item.state === 'open').length);
              return { data: page.items, page: query.page, totalCount: page.total };
            },
            failure => {
              setError(failure);
              return { data: [], page: 0, totalCount: 0 };
            },
          )
        }
        emptyContent={<div style={{ padding: 16 }}>No session events yet. Point the relay's EVENTS_WEBHOOK_URL here.</div>}
      />
      <div style={{ height: 24 }} />
      <Table<Certificate>
        tableRef={certificatesTable}
        title="Certificates the relay issued"
        options={{ paging: true, pageSize: 5, pageSizeOptions: [5, 10, 25], search: false, padding: 'dense' }}
        columns={certificateColumns}
        data={query =>
          fetchCertificates('certificates', { limit: query.pageSize, offset: query.page * query.pageSize, serial }).then(
            page => ({ data: page.items, page: query.page, totalCount: page.total }),
            () => ({ data: [], page: 0, totalCount: 0 }),
          )
        }
      />
      <p style={{ opacity: 0.7, fontSize: 13, marginTop: 16 }}>
        From ShellSetu's signed webhook (session.opened, session.closed, certificate.issued). The webhook sends no event for a refused attempt:
        refusals are in the relay's own log (<code>relay refused</code>, <code>mesh refused</code>).
      </p>
    </Content>
  );
};
