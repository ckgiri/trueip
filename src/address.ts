/** An address as 16-bit groups: 2 for IPv4 and 8 for IPv6. */
export type Groups = readonly number[];

export interface Range {
  groups: Groups;
  bits: number;
}

function parseV4(text: string): Groups | undefined {
  const parts = text.split('.');
  // No leading zeros: some systems read 010 as 8, others as 10.
  if (parts.length !== 4 || !parts.every((part) => /^(?:0|[1-9]\d{0,2})$/.test(part) && Number(part) < 256)) {
    return undefined;
  }
  const [a, b, c, d] = parts.map(Number) as [number, number, number, number];
  return [a * 256 + b, c * 256 + d];
}

function parseV6(text: string): Groups | undefined {
  let source = text;
  const tail: number[] = [];
  const dot = source.indexOf('.');
  if (dot !== -1) {
    // An IPv4 address at the end, as in ::ffff:192.0.2.1
    const colon = source.lastIndexOf(':');
    const v4 = parseV4(source.slice(colon + 1));
    if (colon === -1 || !v4) return undefined;
    tail.push(...v4);
    source = source.slice(0, colon + 1);
    // Keep "::" at the end, but drop a single colon.
    if (!source.endsWith('::')) source = source.slice(0, -1);
  }
  const halves = source.split('::');
  if (halves.length > 2) return undefined;
  const groups: number[][] = [];
  for (const half of halves) {
    const parts = half === '' ? [] : half.split(':');
    if (!parts.every((part) => /^[0-9a-f]{1,4}$/i.test(part))) return undefined;
    groups.push(parts.map((part) => parseInt(part, 16)));
  }
  const [head, rest] = groups as [number[], number[] | undefined];
  const known = head.length + (rest?.length ?? 0) + tail.length;
  if (!rest) return known === 8 ? [...head, ...tail] : undefined;
  // "::" stands for at least one group.
  if (known > 7) return undefined;
  return [...head, ...new Array<number>(8 - known).fill(0), ...rest, ...tail];
}

/** Reads one address without a port. `::ffff:192.0.2.1` becomes IPv4. */
export function parseAddress(text: string): Groups | undefined {
  if (!text.includes(':')) return parseV4(text);
  const zone = text.indexOf('%');
  const groups = parseV6(zone > 0 ? text.slice(0, zone) : text);
  const mapped = groups?.[5] === 0xffff && groups.slice(0, 5).every((group) => group === 0);
  return mapped ? groups.slice(6) : groups;
}

/** Reads an address as proxies write it, for example `192.0.2.1:4711` or `[2001:db8::1]:443`. */
export function parseHop(text: string): Groups | undefined {
  const hop = text.trim();
  const inner = /^\[([^\]]*)\](?::\d+)?$/.exec(hop)?.[1];
  if (inner !== undefined) return inner.includes(':') ? parseAddress(inner) : undefined;
  return parseAddress(hop.replace(/^([\d.]+):\d+$/, '$1'));
}

/** Writes an address in its shortest form (RFC 5952), so that equal addresses are equal strings. */
export function format(groups: Groups): string {
  if (groups.length === 2) return groups.flatMap((group) => [group >> 8, group & 255]).join('.');
  let start = -1;
  let length = 1;
  for (let i = 0; i < 8; i++) {
    let end = i;
    while (groups[end] === 0) end++;
    if (end - i > length) {
      start = i;
      length = end - i;
    }
    if (end > i) i = end;
  }
  const hex = groups.map((group) => group.toString(16));
  if (start === -1) return hex.join(':');
  return `${hex.slice(0, start).join(':')}::${hex.slice(start + length).join(':')}`;
}

/** Reads `10.0.0.0/8` or a single address. */
export function parseRange(text: string): Range | undefined {
  const [address, size, ...more] = text.trim().split('/');
  const groups = parseAddress(address!);
  if (!groups || more.length) return undefined;
  const max = groups.length * 16;
  if (size === undefined) return { groups, bits: max };
  const bits = /^\d{1,3}$/.test(size) ? Number(size) : NaN;
  return bits >= 0 && bits <= max ? { groups, bits } : undefined;
}

export function contains(range: Range, groups: Groups): boolean {
  if (range.groups.length !== groups.length) return false;
  return groups.every((group, i) => {
    const free = 16 - Math.max(0, Math.min(16, range.bits - i * 16));
    return group >> free === range.groups[i]! >> free;
  });
}
