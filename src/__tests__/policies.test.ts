import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { setFetchForTests } from '../client.js';
import { FORTIOS_ENDPOINTS, SECRET_NAME } from '../fortios.js';
import { clearCaches } from '../tools/format.js';
import { dispatchToolCall } from '../tools/index.js';
import { clearNetworkCaches } from '../tools/network.js';
import { FGT, dataOf, fakeForticloud, json, textOf } from './test-helpers.js';
import type { Call, Route } from './test-helpers.js';

const SN = 'FGT60FTK00000041';
const DEVICES = [{ sn: SN, name: 'example-fw', model: 'FortiGate 60F', firmwareVersion: '7.4.4', tunnelAlive: true, subAccountOid: 100 }];
const SUBACCOUNTS = [{ oid: 100, name: 'Example Client' }];

const envelope = (results: unknown) => ({ http_method: 'GET', results, vdom: 'root', status: 'success', http_status: 200, serial: SN, version: 'v7.4.4', build: 2662 });
const FOS = (path: string) => `${FGT}/fgt/${SN}/api/v2/${path}`;
const call = (args: Record<string, unknown>) => dispatchToolCall('forticloud_get_firewall_policies', args);
const fortiosCalls = (calls: Call[]) => calls.filter((c) => c.url.pathname.includes('/fgt/'));
const n = (...xs: string[]) => xs.map((name) => ({ name }));

/** A policy with the fields FortiOS returns, secret-looking ones included (none may come back). */
const pol = (id: number, extra: Record<string, unknown>) => ({
  policyid: id,
  name: `p${id}`,
  status: 'enable',
  action: 'accept',
  srcintf: n('wan1'),
  dstintf: n('internal'),
  srcaddr: n('all'),
  dstaddr: n('all'),
  srcaddr6: [],
  dstaddr6: [],
  service: n('HTTPS'),
  schedule: 'always',
  nat: 'disable',
  'auth-cert': 'SECRET-cert-1',
  'fsso-agent-for-ntlm': 'SECRET-fsso-2',
  ...extra,
});

const POLICIES = [
  pol(1, { dstaddr: n('web-vip') }),
  pol(2, { srcaddr: n('AU'), dstaddr: n('rdp-vip'), service: n('RDP') }),
  pol(3, { srcaddr: n('AU-NZ') }),
  pol(4, { srcaddr: n('office') }),
  pol(5, { srcintf: n('internal'), dstintf: n('wan1'), nat: 'enable' }),
  pol(6, { status: 'disable' }),
  pol(7, { srcintf: n('any'), srcaddr: n('AU'), 'srcaddr-negate': 'enable' }),
  pol(8, { 'internet-service-src': 'enable', 'internet-service-src-name': n('Microsoft-Azure') }),
  pol(9, { srcintf: n('wan-zone'), srcaddr: n('mystery') }),
];

const BASE: Record<string, Route | Response> = {
  'cmdb/firewall/policy': json(envelope(POLICIES)),
  'cmdb/system/interface': json(
    envelope([
      { name: 'wan1', role: 'wan', ip: '198.51.100.2 255.255.255.252', 'pppoe-password': 'SECRET-pppoe-3' },
      { name: 'wan2', role: 'undefined', ip: '203.0.113.6 255.255.255.252' },
      { name: 'internal', role: 'lan', ip: '192.168.1.99 255.255.255.0' },
    ])
  ),
  'cmdb/system/zone': json(envelope([{ name: 'wan-zone', interface: [{ 'interface-name': 'wan2' }] }])),
  'cmdb/firewall/vip': json(
    envelope([
      { name: 'web-vip', extip: '198.51.100.2', extintf: 'wan1', mappedip: [{ range: '192.168.1.10' }], portforward: 'enable', protocol: 'tcp', extport: '443', mappedport: '443' },
      { name: 'rdp-vip', extip: '198.51.100.2', extintf: 'wan1', mappedip: [{ range: '192.168.1.20' }], portforward: 'enable', protocol: 'tcp', extport: '3389', mappedport: '3389' },
    ])
  ),
  'cmdb/firewall/address': json(
    envelope([
      { name: 'all', type: 'ipmask', subnet: '0.0.0.0 0.0.0.0' },
      { name: 'AU', type: 'geography', country: 'AU' },
      { name: 'NZ', type: 'geography', country: 'NZ' },
      { name: 'office', type: 'ipmask', subnet: '192.0.2.0 255.255.255.0' },
    ])
  ),
  'cmdb/firewall/addrgrp': json(envelope([{ name: 'AU-NZ', member: n('AU', 'NZ'), exclude: 'disable' }])),
  'cmdb/system/sdwan': json(envelope({ status: 'disable', zone: n('virtual-wan-link'), members: [] })),
  'cmdb/firewall/vipgrp': json(envelope([])),
};

function routes(reads: Record<string, Route | Response> = {}) {
  const out: Record<string, Route | Response> = { [`${FGT}/devices`]: json(DEVICES), [`${FGT}/subaccounts`]: json(SUBACCOUNTS) };
  for (const [path, r] of Object.entries({ ...BASE, ...reads })) out[FOS(path)] = r;
  return out;
}

const byId = (out: any, id: number) => out.summary.inbound.find((i: any) => i.id === id);

beforeEach(() => {
  process.env.FORTICLOUD_API_ID = 'APIUSER0000000000000';
  process.env.FORTICLOUD_API_PASSWORD = 'Sup3r-Secret-Passw0rd!';
  for (const k of ['FORTICLOUD_AUTH_URL', 'FORTICLOUD_ASSET_URL', 'FORTICLOUD_FGT_URL', 'FORTICLOUD_UNTRUSTED_MARKERS', 'FORTICLOUD_TIME_ZONE']) delete process.env[k];
  clearCaches();
  clearNetworkCaches();
});
afterEach(() => setFetchForTests(undefined));

describe('forticloud_get_firewall_policies', () => {
  it('judges each inbound policy source: any, country, group of countries, specific, negated, internet service, unknown', async () => {
    const { fn, calls } = fakeForticloud(routes());
    setFetchForTests(fn);
    const res = await call({ serial: SN });
    const out = dataOf(res);
    expect(textOf(res)).not.toContain('SECRET');
    // 5 (outbound) and 6 (disabled) are not inbound.
    expect(out.summary.inbound.map((i: any) => i.id)).toEqual([1, 2, 3, 4, 7, 8, 9]);
    expect(byId(out, 1)).toMatchObject({ sourceRestriction: 'any', portForwards: [expect.stringContaining('tcp 443 -> 443')] });
    expect(byId(out, 2)).toMatchObject({ sourceRestriction: 'country', countries: ['AU'], portForwards: [expect.stringContaining('192.168.1.20')] });
    expect(byId(out, 3)).toMatchObject({ sourceRestriction: 'country', countries: ['AU', 'NZ'] });
    expect(byId(out, 4)).toMatchObject({ sourceRestriction: 'specific' });
    expect(byId(out, 4).reason).toContain('192.0.2.0/24');
    expect(byId(out, 7)).toMatchObject({ sourceRestriction: 'any-except', from: ['any interface'] });
    expect(byId(out, 8)).toMatchObject({ sourceRestriction: 'internet-service' });
    expect(byId(out, 9)).toMatchObject({ sourceRestriction: 'unknown', from: ['wan-zone (zone holding wan2)'] });
    expect(out.wanFacing).toEqual({ wan1: 'role wan', wan2: 'public IPv4 address', 'wan-zone': 'zone holding wan2' });
    expect(out.summary.text).toContain('7 inbound policies');
    expect(out.summary.text).toContain('1 open to any source');
    expect(out.summary.text).toContain('2 limited to countries');
    // Every policy is listed, in FortiOS order, with resolved names.
    expect(out.policies.total).toBe(9);
    expect(out.policies.policies[1].sources).toEqual(['AU (country AU)']);
    expect(out.policies.policies[2].sources).toEqual(['AU-NZ (group: AU, NZ)']);
    expect(out.policies.policies[4]).toMatchObject({ id: 5, nat: 'interface address' });
    expect(out.policies.policies[4].inbound).toBeUndefined();
    // No IPv6 object named, so no IPv6 reads: 8 FortiOS reads.
    expect(fortiosCalls(calls)).toHaveLength(8);
  });

  it('inbound_only and policy_id narrow the list; max_rows caps it', async () => {
    const { fn } = fakeForticloud(routes());
    setFetchForTests(fn);
    let out = dataOf(await call({ serial: SN, inbound_only: true, max_rows: 3 }));
    expect(out.policies.policies.map((p: any) => p.id)).toEqual([1, 2, 3]);
    expect(out.policies.shown).toBe('3 of 7; raise max_rows (up to 500) or ask for one policy_id');
    out = dataOf(await call({ serial: SN, max_rows: 2 }));
    expect(out.policies.shown).toBe('2 of 9; raise max_rows (up to 500), set inbound_only or ask for one policy_id');
    out = dataOf(await call({ serial: SN, policy_id: 2 }));
    expect(out.policies.policies.map((p: any) => p.id)).toEqual([2]);
    expect(out.summary.inbound.map((i: any) => i.id)).toEqual([2]);
  });

  it('a group that excludes members is any-except; IPv6 sources are judged too', async () => {
    const policies = [pol(10, { srcaddr: n('not-RU'), srcaddr6: n('AU6') })];
    const { fn, calls } = fakeForticloud(
      routes({
        'cmdb/firewall/policy': json(envelope(policies)),
        'cmdb/firewall/addrgrp': json(envelope([{ name: 'not-RU', member: n('all'), exclude: 'enable', 'exclude-member': n('RU') }])),
        'cmdb/firewall/address': json(envelope([{ name: 'RU', type: 'geography', country: 'RU' }])),
        'cmdb/firewall/address6': json(envelope([{ name: 'AU6', type: 'geography', country: 'AU' }])),
        'cmdb/firewall/addrgrp6': json(envelope([])),
      })
    );
    setFetchForTests(fn);
    const out = dataOf(await call({ serial: SN }));
    expect(byId(out, 10)).toMatchObject({ sourceRestriction: 'any-except', excludedCountries: ['RU'], sourceRestriction6: 'country', countries6: ['AU'] });
    expect(fortiosCalls(calls)).toHaveLength(10);
  });

  it('review fixes: a cut group is unknown; exclusions stay with their group; an all-covering object is any', async () => {
    const big = Array.from({ length: 200 }, (_, i) => `AU${i}`);
    const policies = [
      pol(20, { srcaddr: n('big-AU') }),
      pol(21, { srcaddr: n('all', 'not-RU') }),
      pol(22, { srcaddr: n('not-RU'), 'srcaddr-negate': 'enable' }),
      pol(23, { srcaddr: n('everything', 'AU0') }),
      pol(24, { srcaddr: n('not-RU', 'RU') }),
    ];
    const { fn } = fakeForticloud(
      routes({
        'cmdb/firewall/policy': json(envelope(policies)),
        'cmdb/firewall/address': json(
          envelope([
            ...big.map((name) => ({ name, type: 'geography', country: 'AU' })),
            { name: 'RU', type: 'geography', country: 'RU' },
            { name: 'everything', type: 'ipmask', subnet: '0.0.0.0 0.0.0.0' },
          ])
        ),
        'cmdb/firewall/addrgrp': json(
          envelope([
            { name: 'big-AU', member: n(...big) },
            { name: 'not-RU', member: n('all'), exclude: 'enable', 'exclude-member': n('RU') },
          ])
        ),
      })
    );
    setFetchForTests(fn);
    const out = dataOf(await call({ serial: SN }));
    expect(byId(out, 20)).toMatchObject({ sourceRestriction: 'unknown' });
    expect(byId(out, 20).reason).toContain('more members than this tool reads');
    expect(byId(out, 21)).toMatchObject({ sourceRestriction: 'any' });
    expect(byId(out, 22)).toMatchObject({ sourceRestriction: 'unknown' });
    expect(byId(out, 23)).toMatchObject({ sourceRestriction: 'any' });
    expect(byId(out, 24)).toMatchObject({ sourceRestriction: 'any' });
    expect(out.policies.policies[3].sources[0]).toBe('everything (all addresses: 0.0.0.0/0)');
  });

  it('a policy from an SD-WAN zone holding a WAN member is inbound; a VIP group opens to its port forwards', async () => {
    const policies = [
      pol(30, { srcintf: n('SDWAN'), srcaddr: n('AU'), dstaddr: n('NVR-PF') }),
      pol(31, { srcintf: n('overlay'), srcaddr: n('all') }),
    ];
    const { fn } = fakeForticloud(
      routes({
        'cmdb/firewall/policy': json(envelope(policies)),
        'cmdb/system/sdwan': json(
          envelope({
            status: 'enable',
            zone: n('virtual-wan-link', 'SDWAN', 'overlay'),
            members: [
              { 'seq-num': 1, interface: 'wan1', zone: 'SDWAN' },
              { 'seq-num': 3, interface: 'wan2', zone: 'SDWAN' },
              { 'seq-num': 2, interface: 'vpn-hub', zone: 'overlay' },
            ],
          })
        ),
        'cmdb/firewall/vipgrp': json(envelope([{ name: 'NVR-PF', interface: 'any', member: n('web-vip', 'rdp-vip') }])),
      })
    );
    setFetchForTests(fn);
    const out = dataOf(await call({ serial: SN }));
    expect(out.wanFacing.SDWAN).toBe('SD-WAN zone holding wan1, wan2');
    expect(out.wanFacing.overlay).toBeUndefined();
    expect(out.summary.inbound.map((i: any) => i.id)).toEqual([30]);
    expect(byId(out, 30)).toMatchObject({ sourceRestriction: 'country', countries: ['AU'], from: ['SDWAN (SD-WAN zone holding wan1, wan2)'] });
    expect(byId(out, 30).portForwards).toEqual([expect.stringContaining('tcp 443 -> 443'), expect.stringContaining('tcp 3389 -> 3389')]);
    expect(out.policies.policies[0].destinations[0]).toMatch(/^NVR-PF \(VIP group: web-vip \(VIP .*rdp-vip \(VIP/);
  });

  it('when the SD-WAN settings cannot be read, virtual-wan-link still counts as WAN-facing', async () => {
    const { fn } = fakeForticloud(
      routes({
        'cmdb/firewall/policy': json(envelope([pol(40, { srcintf: n('virtual-wan-link'), srcaddr: n('all') })])),
        'cmdb/system/sdwan': json({ status: 'error', http_status: 403 }, 403),
      })
    );
    setFetchForTests(fn);
    const out = dataOf(await call({ serial: SN }));
    expect(byId(out, 40)).toMatchObject({ sourceRestriction: 'any' });
    expect(out.summary.caveats.join(' ')).toContain('SD-WAN settings could not be read');
  });

  it('unreadable address objects make sources unknown, not open', async () => {
    const { fn } = fakeForticloud(routes({ 'cmdb/firewall/address': json({ status: 'error', http_status: 403 }, 403) }));
    setFetchForTests(fn);
    const out = dataOf(await call({ serial: SN }));
    expect(out.complete).toBe(false);
    expect(out.unreadable).toEqual([expect.objectContaining({ read: 'cmdb firewall/address', reason: 'permission_denied', httpStatus: 403 })]);
    expect(byId(out, 2).sourceRestriction).toBe('unknown');
    expect(byId(out, 1).sourceRestriction).toBe('any');
    expect(out.summary.caveats.join(' ')).toContain('could not be read in full');
  });

  it('when the policies cannot be read, nothing else is asked', async () => {
    const { fn, calls } = fakeForticloud(routes({ 'cmdb/firewall/policy': json({ status: 'error', http_status: 403 }, 403) }));
    setFetchForTests(fn);
    const out = dataOf(await call({ serial: SN }));
    expect(out.summary.text).toContain('could not be read');
    expect(out.policies).toMatchObject({ reason: 'permission_denied', note: 'unavailable' });
    expect(fortiosCalls(calls)).toHaveLength(1);
  });

  it('allowlists name no secret field', () => {
    const fields: string[] = [];
    const walk = (shape: Record<string, unknown>) => {
      for (const [k, v] of Object.entries(shape)) {
        fields.push(k);
        if (v && typeof v === 'object') walk(v as Record<string, unknown>);
      }
    };
    for (const e of ['policiesFull', 'addressGroups', 'addresses6', 'addressGroups6', 'addresses'] as const) walk(FORTIOS_ENDPOINTS[e].fields);
    expect(fields.filter((f) => SECRET_NAME.test(f))).toEqual([]);
  });
});
