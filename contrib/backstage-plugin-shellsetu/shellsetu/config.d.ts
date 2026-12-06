export interface Config {
  shellsetu?: {
    /**
     * Where a session's "Trail" link goes: a log search for that session, e.g. a Grafana dashboard. Placeholders:
     * {serial} (the certificate serial), {host} (the server's name), {user}, {session} (the session ID), {from} and
     * {to} (the session's start and end, as Unix milliseconds, widened by a minute). Each is URL-encoded. Unset: no
     * link.
     * @visibility frontend
     */
    sessionTrailUrl?: string;
  };
}
