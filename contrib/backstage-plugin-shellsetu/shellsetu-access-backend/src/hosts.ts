import ipaddr from 'ipaddr.js';
import { promises as dns } from 'node:dns';

/**
 * Addresses and names: a canonical form for IP addresses, the operator's allowed hosts, and name resolution that
 * fails closed.
 */

/** The canonical text of an IP address (IPv4-mapped IPv6 as IPv4, IPv6 fully expanded), or undefined. */
export function canonicalIp(text: string): string | undefined {
  if (text.includes('%') || !ipaddr.isValid(text)) return undefined;
  // isValid also takes forms such as "10.1" or "0x0a.0.0.1"; only the four-part decimal IPv4 and real IPv6 count.
  if (!text.includes(':') && !ipaddr.IPv4.isValidFourPartDecimal(text)) return undefined;
  const address = ipaddr.process(text);
  return address.kind() === 'ipv6' ? (address as ipaddr.IPv6).toNormalizedString() : address.toString();
}

/** A DNS name, compared without ASCII letter case or a trailing dot. */
export function canonicalName(text: string): string {
  return text.replace(/[A-Z]/g, letter => letter.toLowerCase()).replace(/\.$/, '');
}

export interface AllowedHosts {
  networks: [ipaddr.IPv4 | ipaddr.IPv6, number][];
  /** Exact names, and suffixes for "*.example.com" entries (stored as ".example.com"). */
  names: string[];
  suffixes: string[];
}

const NAME = /^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.?$/;

/** Reads `allowedHosts`: CIDRs (a bare address is that one address), names, and "*.domain" for its subdomains. */
export function parseAllowedHosts(entries: string[]): { allowed: AllowedHosts; invalid: string[] } {
  const allowed: AllowedHosts = { networks: [], names: [], suffixes: [] };
  const invalid: string[] = [];
  for (const raw of entries) {
    const entry = raw.trim();
    if (entry.includes('/')) {
      const network = strictCidr(entry);
      if (network) allowed.networks.push(network);
      else invalid.push(entry);
    } else if (canonicalIp(entry) !== undefined) {
      const address = ipaddr.process(entry);
      allowed.networks.push([address, address.kind() === 'ipv6' ? 128 : 32]);
    } else if (entry.startsWith('*.') && NAME.test(entry.slice(2))) {
      allowed.suffixes.push(`.${canonicalName(entry.slice(2))}`);
    } else if (NAME.test(entry) && !/^[0-9.]+$/.test(entry)) {
      allowed.names.push(canonicalName(entry));
    } else {
      invalid.push(entry);
    }
  }
  return { allowed, invalid };
}

/**
 * A CIDR written in full: a four-part decimal IPv4 address or an IPv6 address, then a prefix length in range (no
 * "10.40/16"). An IPv4-mapped IPv6 network is kept as the IPv4 network it covers.
 */
function strictCidr(entry: string): [ipaddr.IPv4 | ipaddr.IPv6, number] | undefined {
  const match = /^([^/]+)\/([0-9]{1,3})$/.exec(entry);
  if (!match || canonicalIp(match[1]) === undefined) return undefined;
  const bits = Number(match[2]);
  const address = ipaddr.parse(match[1]);
  const v4 = address.kind() === 'ipv4';
  if (bits > (v4 ? 32 : 128)) return undefined;
  // The network address itself: an entry with host bits set ("10.60.0.1/16") is a mistake, not a network.
  const network = v4 ? ipaddr.IPv4.networkAddressFromCIDR(entry) : ipaddr.IPv6.networkAddressFromCIDR(entry);
  if (network.toNormalizedString() !== address.toNormalizedString()) return undefined;
  if (v4) return [address, bits];
  const v6 = address as ipaddr.IPv6;
  if (v6.isIPv4MappedAddress()) return bits >= 96 ? [v6.toIPv4Address(), bits - 96] : undefined;
  return [v6, bits];
}

/** Whether a host is allowed: an address by the networks, a name by the names (names are not resolved here). */
export function hostAllowed(allowed: AllowedHosts, host: string): boolean {
  const ip = canonicalIp(host);
  if (ip !== undefined) {
    const address = ipaddr.process(ip);
    return allowed.networks.some(([network, bits]) => network.kind() === address.kind() && address.match(network, bits));
  }
  const name = canonicalName(host);
  return allowed.names.includes(name) || allowed.suffixes.some(suffix => name.endsWith(suffix) && name.length > suffix.length);
}

/** Resolves a host to its canonical addresses. `[]` when the name does not exist; throws when it cannot say now. */
export type Resolver = (host: string) => Promise<string[]>;

const NO_SUCH_NAME = new Set(['ENOTFOUND', 'ENODATA', 'NXDOMAIN']);

/** How long one lookup may take before it counts as "cannot be resolved now". */
export const LOOKUP_TIMEOUT_MS = 3000;

/** The system's resolver: every address of the name, IPv4 and IPv6. A transient failure is an error (fail closed). */
export const systemResolver: Resolver = async host => {
  const ip = canonicalIp(host);
  if (ip !== undefined) return [ip];
  try {
    let timer: NodeJS.Timeout | undefined;
    const timeout = new Promise<never>((_, reject) => {
      timer = setTimeout(() => reject(Object.assign(new Error(`no answer within ${LOOKUP_TIMEOUT_MS} ms`), { code: 'ETIMEOUT' })), LOOKUP_TIMEOUT_MS);
    });
    const answers = await Promise.race([dns.lookup(host, { all: true, verbatim: true }), timeout]).finally(() => clearTimeout(timer));
    return [...new Set(answers.map(answer => canonicalIp(answer.address)).filter((a): a is string => a !== undefined))];
  } catch (error) {
    if (NO_SUCH_NAME.has((error as NodeJS.ErrnoException).code ?? '')) return [];
    throw new Error(`the name ${host} could not be resolved now: ${(error as Error).message}`);
  }
};
