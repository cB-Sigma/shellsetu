/** "4m 12s", "1h 03m": from start to end, or to now for a session still open. */
export function duration(start?: string, end?: string, now = Date.now()): string {
  if (!start) return '';
  const seconds = Math.max(0, Math.round(((end ? Date.parse(end) : now) - Date.parse(start)) / 1000));
  const h = Math.floor(seconds / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  const s = seconds % 60;
  if (h) return `${h}h ${String(m).padStart(2, '0')}m`;
  if (m) return `${m}m ${String(s).padStart(2, '0')}s`;
  return `${s}s`;
}

/** A local date and time, to the second. */
export function when(time?: string): string {
  return time ? new Date(time).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'medium' }) : '';
}

/** The local time of day, to the second; today's date is left out. */
export function clock(time?: string): string {
  if (!time) return '';
  const date = new Date(time);
  const today = date.toDateString() === new Date().toDateString();
  return today ? date.toLocaleTimeString(undefined, { timeStyle: 'medium' }) : when(time);
}

/** 18233 -> "17.8 KB". */
export function bytes(count?: number): string {
  if (count === undefined) return '';
  if (count < 1024) return `${count} B`;
  if (count < 1024 * 1024) return `${(count / 1024).toFixed(1)} KB`;
  return `${(count / 1024 / 1024).toFixed(1)} MB`;
}

/** Where the relay dialled: host, with :port when it is not 22. */
export function endpoint(target: { host?: string; port?: number }): string {
  return target.port && target.port !== 22 ? `${target.host}:${target.port}` : target.host ?? '';
}

/** The session's trail link from the configured template (sessionTrailUrl), or undefined without one. */
export function trailLink(
  template: string | undefined,
  session: { id: string; user?: string; start?: string; end?: string; target: { name?: string }; certificate?: { serial?: string } },
  now = Date.now(),
): string | undefined {
  if (!template || !session.start) return undefined;
  const values: Record<string, string> = {
    serial: session.certificate?.serial ?? '',
    host: session.target.name ?? '',
    user: session.user ?? '',
    session: session.id,
    from: String(Date.parse(session.start) - 60_000),
    to: String((session.end ? Date.parse(session.end) : now) + 60_000),
  };
  return template.replace(/\{(serial|host|user|session|from|to)\}/g, (_, name: string) => encodeURIComponent(values[name]));
}

/** What a certificate's "verified" means, in words (docs/WEBHOOKS.md: false is unknown, not forged). */
export function verification(verified: boolean | undefined): string {
  return verified ? 'issued by this relay' : 'issuer not known to this relay';
}
