import assert from 'node:assert/strict';
import { createServer, get } from 'node:http';
import { BlockList, isIP, isIPv4, isIPv6 } from 'node:net';
import { test } from 'node:test';
import proxyAddr from 'proxy-addr';
import { trueIp } from 'trueip';

const req = (remoteAddress, headers = {}) => ({ headers, socket: { remoteAddress } });
const xff = (value) => ({ 'x-forwarded-for': value });

test('reads no header without trust', () => {
  const headers = { 'x-client-ip': '1.1.1.1', 'x-forwarded-for': '2.2.2.2', 'cf-connecting-ip': '3.3.3.3' };
  assert.equal(trueIp()(req('203.0.113.7', headers)), '203.0.113.7');
  assert.equal(trueIp({ trust: 0 })(req('203.0.113.7', headers)), '203.0.113.7');
  assert.equal(trueIp({ trust: [] })(req('203.0.113.7', headers)), '203.0.113.7');
});

test('trust as a number of proxies', () => {
  const one = trueIp({ trust: 1 });
  assert.equal(one(req('10.0.0.1', xff('203.0.113.7'))), '203.0.113.7');
  assert.equal(one(req('10.0.0.1', xff('6.6.6.6, 203.0.113.7'))), '203.0.113.7', 'faked first entry');
  assert.equal(one(req('10.0.0.1')), '10.0.0.1');
  assert.equal(one(req(undefined, xff('203.0.113.7'))), '203.0.113.7', 'proxy on a Unix socket');
  const two = trueIp({ trust: 2 });
  assert.equal(two(req('10.0.0.1', xff('6.6.6.6, 203.0.113.7, 10.0.0.2'))), '203.0.113.7');
  assert.equal(two(req('10.0.0.1', xff('203.0.113.7'))), '203.0.113.7');
});

test('trust as a list of proxies', () => {
  const getIp = trueIp({ trust: ['loopback', 'private', '198.51.100.4'] });
  assert.equal(getIp(req('10.0.0.1', xff('6.6.6.6, 203.0.113.7, 198.51.100.4'))), '203.0.113.7');
  assert.equal(getIp(req('203.0.113.7', xff('6.6.6.6'))), '203.0.113.7', 'direct visitor with a faked header');
  assert.equal(getIp(req('198.51.100.5', xff('6.6.6.6'))), '198.51.100.5');
  assert.equal(getIp(req('::ffff:127.0.0.1', xff('203.0.113.7'))), '203.0.113.7');
  assert.equal(getIp(req('10.0.0.1', xff('10.0.0.3, 10.0.0.2'))), '10.0.0.3', 'visitor in the own network');
  assert.equal(getIp(req(undefined, xff('6.6.6.6'))), undefined);
});

test('an unreadable hop means that the address is not known', () => {
  for (const value of ['unknown', '6.6.6.6, unknown', '6.6.6.6,', '6.6.6.6, 1.2.3.4.5', '6.6.6.6, _hidden']) {
    assert.equal(trueIp({ trust: 1 })(req('10.0.0.1', xff(value))), undefined, value);
    assert.equal(trueIp({ trust: ['private'] })(req('10.0.0.1', xff(value))), undefined, value);
  }
});

test('headers with one address', () => {
  const getIp = trueIp({ trust: ['198.51.100.0/24'], header: 'CF-Connecting-IP' });
  const headers = { 'cf-connecting-ip': '203.0.113.7' };
  assert.equal(getIp(req('198.51.100.9', headers)), '203.0.113.7');
  assert.equal(getIp(req('6.6.6.6', headers)), '6.6.6.6', 'not from the proxy');
  assert.equal(getIp(req('198.51.100.9')), '198.51.100.9');
  assert.equal(getIp(req('198.51.100.9', { 'cf-connecting-ip': '6.6.6.6, 203.0.113.7' })), undefined);
});

test('the Forwarded header', () => {
  const getIp = trueIp({ trust: 1, header: 'forwarded' });
  for (const [value, expected] of [
    ['for=203.0.113.7;proto=https;by=10.0.0.1', '203.0.113.7'],
    ['proto=https; For="203.0.113.7:4711"', '203.0.113.7'],
    ['for=6.6.6.6, for="[2001:DB8::1]:443"', '2001:db8::1'],
    ['for="6.6.6.6, for=203.0.113.7', '203.0.113.7'],
    ['for="6.6.6.6\\", for=203.0.113.7;by="x"', '203.0.113.7'],
    ['for=unknown', undefined],
    ['by=6.6.6.6', undefined],
    ['xfor=6.6.6.6', undefined],
  ]) {
    assert.equal(getIp(req('10.0.0.1', { forwarded: value })), expected, value);
  }
});

test('the standard Request object', () => {
  const request = new Request('https://example.com', {
    headers: { 'x-forwarded-for': '6.6.6.6, 203.0.113.7', 'cf-connecting-ip': '203.0.113.8' },
  });
  assert.equal(trueIp({ trust: 1 })(request), '203.0.113.7');
  assert.equal(trueIp({ trust: 1, header: 'cf-connecting-ip' })(request), '203.0.113.8');
  assert.equal(trueIp()(request, '203.0.113.9'), '203.0.113.9');
  assert.equal(trueIp({ trust: ['private'] })(request, '10.0.0.1'), '203.0.113.7');
  assert.equal(trueIp({ trust: 1 })(new Request('https://example.com')), undefined);
  assert.throws(() => trueIp()(request), /second argument/);
  assert.throws(() => trueIp({ trust: ['private'] })(request), /second argument/);
});

test('ports, zones and different spellings', () => {
  const getIp = trueIp();
  for (const [input, expected] of [
    ['203.0.113.7:4711', '203.0.113.7'],
    ['[2001:db8::1]', '2001:db8::1'],
    ['[2001:db8::1]:443', '2001:db8::1'],
    ['fe80::1%eth0', 'fe80::1'],
    ['::ffff:203.0.113.7', '203.0.113.7'],
    ['::FFFF:cb00:7107', '203.0.113.7'],
    ['2001:0DB8:0:0:1:0:0:1', '2001:db8::1:0:0:1'],
    ['2001:db8:0:1:1:1:1:1', '2001:db8:0:1:1:1:1:1'],
    ['::', '::'],
    ['010.0.0.1', undefined],
    ['[1.2.3.4]', undefined],
    ['1.2.3', undefined],
    ['', undefined],
  ]) {
    assert.equal(getIp(req(input)), expected, input);
  }
});

test('wrong options throw at the start', () => {
  for (const trust of [true, false, -1, 1.5, NaN, '10.0.0.1', null, {}]) {
    assert.throws(() => trueIp({ trust }), TypeError, String(trust));
  }
  for (const entry of ['nginx', '10.0.0.0/33', '10.0.0.0/', '10.0.0.0/8/8', '::1/129', '', 5, 'constructor']) {
    assert.throws(() => trueIp({ trust: [entry] }), /not an IP address/, String(entry));
  }
  assert.throws(() => trueIp({ trust: ['0.0.0.0/0'] }), /believe everyone/);
  assert.throws(() => trueIp({ header: 'x-real-ip' }), /together with trust/);
  assert.throws(() => trueIp({ trust: 1, header: '' }), TypeError);
});

test('a real server', async () => {
  const getIp = trueIp({ trust: ['loopback'] });
  const server = createServer((request, response) => response.end(String(getIp(request))));
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const ask = (headers) =>
    new Promise((resolve, reject) => {
      get({ port: server.address().port, host: '127.0.0.1', headers, agent: false }, async (response) => {
        let body = '';
        for await (const chunk of response) body += chunk;
        resolve(body);
      }).on('error', reject);
    });
  try {
    assert.equal(await ask({}), '127.0.0.1');
    assert.equal(await ask({ 'X-Client-IP': '6.6.6.6' }), '127.0.0.1');
    assert.equal(await ask({ 'X-Forwarded-For': ['6.6.6.6', '203.0.113.7'] }), '203.0.113.7', 'two headers');
  } finally {
    server.close();
  }
});

// A small generator with a fixed seed, so that a failure can be repeated.
let seed = 11;
const random = (max) => (seed = (seed * 48271) % 2147483647) % max;
const pick = (list) => list[random(list.length)];
const v4 = () => Array.from({ length: 4 }, () => pick([0, 1, 10, 127, 192, 255, random(256)])).join('.');
const v6 = () => {
  const groups = Array.from({ length: 8 }, () => pick(['0', '0', '0', 'ffff', random(65536).toString(16)]));
  const from = random(8);
  const to = from + 1 + random(8 - from);
  return pick([groups.join(':'), `${groups.slice(0, from).join(':')}::${groups.slice(to).join(':')}`]);
};

test('agrees with Node.js on which addresses are valid, and on their short form', () => {
  const getIp = trueIp();
  const mapped = /^::ffff:/;
  for (let i = 0; i < 60_000; i++) {
    let text = pick([v4, v6])();
    if (random(3) === 0) {
      const at = random(text.length);
      text = text.slice(0, at) + pick(['', ':', '.', '0', 'g', '::', ' ', '1.2.3.4']) + text.slice(at + random(2));
    }
    if (/^\s|\s$/.test(text) || /^[\d.]+:\d+$/.test(text)) continue;
    const ip = getIp(req(text));
    assert.equal(ip !== undefined, isIP(text) !== 0, text);
    if (isIPv4(text)) assert.equal(ip, text);
    if (isIPv6(text)) {
      const short = new URL(`http://[${text}]`).hostname.slice(1, -1);
      if (mapped.test(short) && short.split(':').length === 5) assert.ok(isIPv4(ip), text);
      else assert.equal(ip, short, text);
    }
  }
});

test('agrees with Node.js on ranges', () => {
  for (let i = 0; i < 20_000; i++) {
    const four = random(2) === 0;
    const base = four ? v4() : `2001:db8:${random(4)}:${random(4)}::${random(65536).toString(16)}`;
    const other = four
      ? base.replace(/\d+$/, String(random(256))).replace(/\.\d+\./, pick(['.0.', '.1.', '.255.']))
      : `2001:db8:${random(4)}:${random(4)}::${random(65536).toString(16)}`;
    const bits = 1 + random(four ? 32 : 128);
    const list = new BlockList();
    list.addSubnet(base, bits, four ? 'ipv4' : 'ipv6');
    const inside = trueIp({ trust: [`${base}/${bits}`] })(req(other, xff('203.0.113.7'))) === '203.0.113.7';
    assert.equal(inside, list.check(other, four ? 'ipv4' : 'ipv6'), `${other} in ${base}/${bits}`);
  }
});

test('agrees with proxy-addr, which Express uses', () => {
  const trust = ['10.0.0.0/8', '127.0.0.1', '2001:db8::/32'];
  const getIp = trueIp({ trust });
  const compiled = proxyAddr.compile(trust);
  const hop = () => pick(['10.0.0.1', '10.9.9.9', '127.0.0.1', '2001:db8::5', '203.0.113.7', '6.6.6.6', '2001:db9::1']);
  for (let i = 0; i < 20_000; i++) {
    const request = req(hop(), random(6) ? xff(Array.from({ length: 1 + random(4) }, hop).join(', ')) : {});
    assert.equal(getIp(request), proxyAddr(request, compiled), JSON.stringify(request));
    const hops = random(4);
    assert.equal(
      trueIp({ trust: hops })(request),
      proxyAddr(request, (_, n) => n < hops),
      JSON.stringify(request),
    );
  }
});
