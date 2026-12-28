import { contains, format, parseHop, parseRange, type Groups, type Range } from './address.js';

/** Any request of a Node.js server, also from Express, Fastify and other frameworks. */
export interface NodeRequest {
  headers: Record<string, string | string[] | undefined>;
  socket?: { remoteAddress?: string | undefined } | null;
}

/** The standard `Request`, as in Bun, Deno, Cloudflare Workers and Next.js. */
export interface FetchRequest {
  headers: { get(name: string): string | null };
}

export interface TrueIpOptions {
  /**
   * Which proxies to believe.
   *
   * - A number: how many proxies are in front of your server. Only use this if
   *   nobody can reach your server without them.
   * - A list: the addresses of your proxies, such as `'10.0.0.0/8'`,
   *   `'loopback'` or `'private'`.
   *
   * Without this option, no header is read.
   */
  trust?: number | readonly string[];
  /**
   * The header that your proxy writes. The default is `x-forwarded-for`.
   * `forwarded` is read by its own rules (RFC 7239). Any other header must
   * hold exactly one address, as `cf-connecting-ip` does.
   */
  header?: string;
}

/**
 * Returns the address of the visitor, or `undefined` if it is not known.
 * Pass `address`, the address of the connection, if the request does not have it.
 */
export type GetIp = (request: NodeRequest | FetchRequest, address?: string) => string | undefined;

const NAMES: Record<string, readonly string[]> = {
  loopback: ['127.0.0.0/8', '::1'],
  private: ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', 'fc00::/7'],
  linklocal: ['169.254.0.0/16', 'fe80::/10'],
};

function toRanges(trust: readonly unknown[]): Range[] {
  return trust.flatMap((entry) => {
    const list = Object.hasOwn(NAMES, String(entry)) ? NAMES[String(entry)]! : [entry];
    return list.map((text) => {
      const range = typeof text === 'string' ? parseRange(text) : undefined;
      if (!range) throw new TypeError(`trueip: "${String(text)}" in trust is not an IP address or range`);
      if (range.bits === 0) throw new TypeError(`trueip: "${String(text)}" in trust would believe everyone`);
      return range;
    });
  });
}

/** The address of each hop in a list header. The last one was written by the nearest proxy. */
function readHops(name: string, value: string): (Groups | undefined)[] {
  if (!value.trim()) return [];
  // Splitting inside quotes is right here: an open quote that a visitor sends
  // must not hide what a trusted proxy adds after it.
  return value.split(',').map((part) => {
    if (name !== 'forwarded') return parseHop(part);
    const hop = /(?:^|;)\s*for\s*=\s*(?:"([^"]*)"|([^";\s]*))\s*(?:;|$)/i.exec(part);
    return hop ? parseHop(hop[1] ?? hop[2]!) : undefined;
  });
}

/**
 * Makes a function that finds the address of a visitor. Wrong options throw here,
 * and not later while requests come in.
 *
 * ```js
 * const getIp = trueIp({ trust: 1 }); // one proxy, such as nginx, in front
 * getIp(req); // '203.0.113.7'
 * ```
 */
export function trueIp(options: TrueIpOptions = {}): GetIp {
  const { trust = 0, header } = options;
  const isList = Array.isArray(trust);
  if (!isList && !(Number.isInteger(trust) && (trust as number) >= 0)) {
    throw new TypeError('trueip: trust must be the number of your proxies, or a list of their addresses');
  }
  const ranges = isList ? toRanges(trust) : [];
  const hops = isList ? 0 : (trust as number);
  const usesHeader = isList ? ranges.length > 0 : hops > 0;
  if (header !== undefined && (typeof header !== 'string' || !header.trim())) {
    throw new TypeError('trueip: header must be the name of a header');
  }
  if (header !== undefined && !usesHeader) {
    throw new TypeError(`trueip: the header "${header}" is only read together with trust, because anyone can send it`);
  }
  const name = (header ?? 'x-forwarded-for').trim().toLowerCase();
  const isChain = name === 'x-forwarded-for' || name === 'forwarded';
  const isTrusted = (groups: Groups): boolean => ranges.some((range) => contains(range, groups));

  return (request, address) => {
    const { headers } = request;
    const isFetch = typeof headers.get === 'function';
    const connection = address ?? (isFetch ? undefined : (request as NodeRequest).socket?.remoteAddress);
    if (isFetch && address === undefined && hops === 0) {
      throw new TypeError(
        'trueip: this request has no connection address. Pass it as the second argument, or set trust to a number',
      );
    }
    const nearest = connection === undefined ? undefined : parseHop(connection);
    const result = (groups: Groups | undefined): string | undefined => groups && format(groups);
    if (!usesHeader) return result(nearest);
    if (isList && !(nearest && isTrusted(nearest))) return result(nearest);

    const raw = isFetch ? (headers as FetchRequest['headers']).get(name) : (headers as NodeRequest['headers'])[name];
    const value = Array.isArray(raw) ? raw.join(',') : (raw ?? '');
    if (!isChain) return result(value.trim() ? parseHop(value) : nearest);

    const chain = [...readHops(name, value), nearest];
    if (!isList) return result(chain[Math.max(0, chain.length - 1 - hops)]);
    let i = chain.length - 1;
    while (i > 0 && chain[i] && isTrusted(chain[i]!)) i--;
    return result(chain[i]);
  };
}
