import { canonicalIp, canonicalName, Resolver } from './hosts';
import { Endpoint } from './rule';

/** The most names resolved for one chosen-port question. */
export const MAX_NAMES = 32;

/**
 * Whether a session on `port` of `server` would in fact reach another server the catalog knows (the same machine on
 * that server's port): docs/ACCESS_SERVICE.md, "A port the person chose". `endpoints` must hold every ssh-server
 * Resource with a usable host and port, trusted or not. Hosts are compared by spelling and by their addresses: a
 * name that does not exist matches no address; a name that cannot be resolved now throws (the caller refuses).
 */
export async function reachesAnother(server: Endpoint, port: number, endpoints: Endpoint[], resolve: Resolver): Promise<boolean> {
  if (port === server.port) return false;
  const others = endpoints.filter(other => other.id !== server.id && other.port === port);
  if (others.length === 0) return false;
  const name = canonicalName(server.host);
  if (others.some(other => canonicalName(other.host) === name)) return true;
  // An address is compared in its canonical form; a name by the addresses it resolves to.
  const addresses = async (host: string) => {
    const ip = canonicalIp(host);
    return ip !== undefined ? [ip] : (await resolve(host)).map(address => canonicalIp(address) ?? address);
  };
  // Bounded: at most this many names are resolved for one question; more is refused rather than slow.
  const names = new Set([server.host, ...others.map(other => other.host)].filter(host => canonicalIp(host) === undefined).map(canonicalName));
  if (names.size > MAX_NAMES) throw new Error(`more than ${MAX_NAMES} server names share port ${port}: refused rather than resolve them all`);
  const mine = new Set(await addresses(server.host));
  for (const other of others) {
    if ((await addresses(other.host)).some(address => mine.has(address))) return true;
  }
  return false;
}

/**
 * The port rule: a server's own port is always allowed; any other port only when chosen ports are allowed and it
 * does not reach another known server.
 */
export async function portAllowed(options: {
  server: Endpoint;
  port: number;
  endpoints: Endpoint[];
  allowChosenPorts: boolean;
  resolve: Resolver;
}): Promise<boolean> {
  const { server, port, endpoints, allowChosenPorts, resolve } = options;
  if (port === server.port) return true;
  if (!allowChosenPorts) return false;
  return !(await reachesAnother(server, port, endpoints, resolve));
}
