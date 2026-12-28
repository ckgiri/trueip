# trueip

Finds the real IP address of a visitor behind proxies, and ignores headers that anyone can fake.

[![npm version](https://img.shields.io/npm/v/trueip?color=cb3837&logo=npm)](https://www.npmjs.com/package/trueip)
[![CI](https://github.com/ckgiri/trueip/actions/workflows/ci.yml/badge.svg)](https://github.com/ckgiri/trueip/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

- Headers count only if a proxy you trust has written them.
- It reads `X-Forwarded-For`, `Forwarded` and headers such as `CF-Connecting-IP`.
- The same visitor always gives the same text, so the result works as a key for rate limits.
- It works with Node.js servers and with the standard `Request` of Bun, Deno and Workers.
- It has TypeScript types and zero dependencies.

```sh
npm install trueip
```

## Use

Tell it once which proxies are in front of your server:

```js
import { createServer } from 'node:http';
import { trueIp } from 'trueip';

const getIp = trueIp({ trust: ['loopback'] }); // nginx on the same computer

createServer((req, res) => {
  res.end(getIp(req)); // '203.0.113.7'
}).listen(3000);
```

| Your setup                              | Options                                                              |
| --------------------------------------- | -------------------------------------------------------------------- |
| No proxy                                | none: `trueIp()`                                                     |
| nginx or Caddy on the same computer     | `{ trust: ['loopback'] }`                                            |
| A load balancer in your private network | `{ trust: ['private'] }`                                             |
| One proxy, and no way around it         | `{ trust: 1 }`                                                       |
| Cloudflare in front of your server      | `{ trust: [/* Cloudflare's ranges */], header: 'cf-connecting-ip' }` |
| Cloudflare Workers                      | `{ trust: 1, header: 'cf-connecting-ip' }`                           |

Cloudflare publishes [its ranges](https://www.cloudflare.com/ips/). They can change, so trueip does not include them.

### `trust`

- **A list** of addresses and ranges, such as `'198.51.100.4'` or `'10.0.0.0/8'`. This is the safer choice, because the address of the connection is checked too. There are three names for common ranges: `'loopback'`, `'private'` and `'linklocal'`.
- **A number** of proxies. Use it only if nobody can reach your server directly. Otherwise a visitor can send the header without a proxy and choose any address.

### `header`

The default is `x-forwarded-for`. For `forwarded`, the rules of RFC 7239 apply. Any other header must hold exactly one address.

### Bun, Deno and other servers

A standard `Request` does not know the address of its connection, so pass it as the second argument:

```js
Bun.serve({
  fetch(request, server) {
    const ip = getIp(request, server.requestIP(request)?.address);
    return new Response(ip);
  },
});
```

## The result

- It is `undefined` if the address is not known, for example after the visitor has disconnected or if a proxy sent `unknown`.
- Ports and zones are removed. `::ffff:203.0.113.7` becomes `203.0.113.7`.
- IPv6 addresses are in their short form: `2001:0DB8:0:0:0:0:0:1` becomes `2001:db8::1`.
- If the header is missing, you get the address of the connection, which can be your proxy.
- Wrong options throw an error when you call `trueIp`, before the first visitor arrives.

An IP address does not prove who someone is. Many people can share one, and it is personal data under laws such as the GDPR.

## Compared with request-ip

request-ip 3.3.0 believes headers from everyone. This visitor connects directly from `203.0.113.7` and sends one faked header:

| Faked header               | request-ip | trueip        |
| -------------------------- | ---------- | ------------- |
| `X-Client-IP: 6.6.6.6`     | `6.6.6.6`  | `203.0.113.7` |
| `X-Forwarded-For: 6.6.6.6` | `6.6.6.6`  | `203.0.113.7` |

If you use Express or Fastify, their own `req.ip` with the `trust proxy` or `trustProxy` setting is safe too. The tests compare trueip with [proxy-addr](https://github.com/jshttp/proxy-addr), which Express uses.

## License

[MIT](LICENSE)
