/** A session as the backend serves it: its session.opened event, completed by its session.closed one. */
export interface Session {
  id: string;
  user?: string;
  clientAddress?: string;
  clientKind?: string;
  /** "agent" when the session is held to the agent policy because of its credential, else "person". */
  credentialKind?: string;
  /** For an agent's session: the person's stable ID at the issuer. */
  subject?: string;
  /** The address dialled, when it was pinned at ticket time and may differ from target.host. */
  dialAddress?: string;
  target: { id?: string; name?: string; host?: string; port?: number };
  personal?: boolean;
  certificate?: { serial?: string; fingerprint?: string; verified?: boolean };
  start?: string;
  end?: string;
  endReason?: string;
  closeCode?: number;
  bytesToServer?: number;
  bytesToBrowser?: number;
  state: 'open' | 'closed';
}

/** A certificate.issued event's certificate, with the event's time. */
export interface Certificate {
  user?: string;
  serial?: string;
  fingerprint?: string;
  validBefore?: string;
  issuer?: string;
  time: string;
}

/** One page of a list, as the backends serve it. */
export interface Page<T> {
  items: T[];
  total: number;
  /** "own": the reader may see only their own records. */
  scope?: 'all' | 'own';
}
