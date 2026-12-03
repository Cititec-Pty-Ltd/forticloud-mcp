import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { SWEEP_INTERVAL_MS, TtlCache, credentialKey } from '../cache.js';
import { getConfig, makeApi, runWithConfig, setFetchForTests } from '../client.js';
import { dispatchToolCall } from '../tools/index.js';
import { clearCaches, resolveDevice } from '../tools/format.js';
import { deviceInfo } from '../tools/network.js';
import { ASSET, FGT, dataOf, fakeForticloud, json } from './test-helpers.js';
import type { Call } from './test-helpers.js';

const PASSWORD = 'Cache-Test-Passw0rd!';
const MIN = 60_000;

const DEVICES = [
  { sn: 'FGT60FTK00000001', name: 'site-a-fw', model: 'FortiGate 60F', firmwareVersion: '7.2.8', tunnelAlive: true, subAccountOid: 100, total: 2 },
  { sn: 'FGT40FTK00000002', name: 'site-b-fw', model: 'FortiGate 40F', firmwareVersion: '7.0.15', tunnelAlive: false, subAccountOid: 200, total: 2 },
];
const SUBACCOUNTS = { total: 2, data: [{ oid: 100, name: 'Example Account A', parent: 0 }, { oid: 200, name: 'Example Account B', parent: 0 }] };
const FOLDERS = { status: 0, folders: [{ folderId: 1, folderName: 'Folder One', folderPath: '/Folder One', assetCount: 3 }] };

const call = (name: string, args: Record<string, unknown> = {}) => dispatchToolCall(name, args);
const count = (calls: Call[], suffix: string) => calls.filter((c) => c.url.pathname.endsWith(suffix)).length;
const api = () => makeApi(getConfig()!);

beforeEach(() => {
  process.env.FORTICLOUD_API_ID = 'APIUSER0000000000000';
  process.env.FORTICLOUD_API_PASSWORD = PASSWORD;
  for (const k of ['FORTICLOUD_AUTH_URL', 'FORTICLOUD_ASSET_URL', 'FORTICLOUD_FGT_URL', 'FORTICLOUD_ASSET_CLIENT_ID', 'FORTICLOUD_FGT_CLIENT_ID']) {
    delete process.env[k];
  }
  vi.useFakeTimers({ toFake: ['Date'] });
  vi.setSystemTime(new Date('2026-06-01T00:00:00Z'));
  clearCaches();
});
afterEach(() => {
  vi.useRealTimers();
  setFetchForTests(undefined);
});

describe('TtlCache', () => {
  it('shares a load in flight', async () => {
    const cache = new TtlCache<number>({ ttlMs: MIN, maxEntries: 10 });
    let release!: (v: number) => void;
    const load = vi.fn(() => new Promise<number>((r) => (release = r)));
    const a = cache.get('k', load);
    const b = cache.get('k', load);
    release(7);
    expect(await Promise.all([a, b])).toEqual([7, 7]);
    expect(load).toHaveBeenCalledTimes(1);
  });
  it('keeps a value for its TTL, then loads again', async () => {
    const cache = new TtlCache<number>({ ttlMs: MIN, maxEntries: 10 });
    let n = 0;
    const load = async () => ++n;
    expect(await cache.get('k', load)).toBe(1);
    vi.advanceTimersByTime(MIN - 1);
    expect(await cache.get('k', load)).toBe(1);
    vi.advanceTimersByTime(1);
    expect(await cache.get('k', load)).toBe(2);
  });
  it('never keeps an error or a value `keep` rejects', async () => {
    const cache = new TtlCache<{ ok: boolean }>({ ttlMs: MIN, maxEntries: 10, keep: (v) => v.ok });
    await expect(cache.get('k', async () => Promise.reject(new Error('boom')))).rejects.toThrow('boom');
    expect(cache.size).toBe(0);
    expect(await cache.get('k', async () => ({ ok: false }))).toEqual({ ok: false });
    expect(cache.size).toBe(0);
    cache.set('k', { ok: false });
    expect(cache.size).toBe(0);
    expect(await cache.get('k', async () => ({ ok: true }))).toEqual({ ok: true });
    expect(cache.size).toBe(1);
  });
  it('a failed or partial refresh keeps the value it was asked to replace', async () => {
    const cache = new TtlCache<{ ok: boolean; n: number }>({ ttlMs: 10 * MIN, maxEntries: 10, keep: (v) => v.ok });
    await cache.get('k', async () => ({ ok: true, n: 1 }));
    vi.advanceTimersByTime(MIN);
    await expect(cache.get('k', async () => Promise.reject(new Error('boom')), 1)).rejects.toThrow('boom');
    expect(await cache.peek('k')).toEqual({ ok: true, n: 1 });
    expect(await cache.get('k', async () => ({ ok: false, n: 2 }), 1)).toEqual({ ok: false, n: 2 });
    expect(await cache.peek('k')).toEqual({ ok: true, n: 1 });
  });
  it('sweeps expired entries on insert, at most once a minute', async () => {
    const cache = new TtlCache<number>({ ttlMs: 30_000, maxEntries: 10 });
    await cache.get('a', async () => 1); // first insert sweeps (nothing to drop)
    vi.advanceTimersByTime(40_000);
    await cache.get('b', async () => 2); // 'a' expired, but the last sweep was 40 s ago
    expect(cache.size).toBe(2);
    vi.advanceTimersByTime(SWEEP_INTERVAL_MS - 40_000);
    await cache.get('c', async () => 3); // a minute since the last sweep: 'a' goes, 'b' (20 s old) stays
    expect(cache.size).toBe(2);
    expect(await cache.peek('a')).toBeUndefined();
    expect(await cache.peek('b')).toBe(2);
  });
  it('caps its size, dropping the oldest first', async () => {
    const cache = new TtlCache<string>({ ttlMs: MIN, maxEntries: 2 });
    for (const k of ['a', 'b', 'c']) await cache.get(k, async () => k);
    expect(cache.size).toBe(2);
    expect(await cache.peek('a')).toBeUndefined();
    expect(await cache.peek('c')).toBe('c');
  });
  it('credential keys are SHA-256 digests that never contain the credential', () => {
    const key = credentialKey(['user', PASSWORD]);
    expect(key).toMatch(/^[0-9a-f]{64}$/);
    expect(key).not.toContain(PASSWORD);
    expect(credentialKey(['user', 'other'])).not.toBe(key);
    const apiKey = api().cacheKey;
    expect(apiKey).toMatch(/^[0-9a-f]{64}$/);
    expect(apiKey).not.toContain(PASSWORD);
    expect(apiKey).not.toContain('APIUSER');
  });
});

describe('asset folders cache (1 hour)', () => {
  it('lists folders from the cache for an hour, then reads them again', async () => {
    const { fn, calls } = fakeForticloud({ [`${ASSET}/folders/list`]: json(FOLDERS) });
    setFetchForTests(fn);
    const first = dataOf(await call('forticloud_list_folders'));
    expect(first.folders).toEqual([{ folderId: 1, name: 'Folder One', path: '/Folder One', assets: 3 }]);
    vi.advanceTimersByTime(59 * MIN);
    expect(dataOf(await call('forticloud_list_folders', { name: 'one' }))).toEqual(first);
    expect(count(calls, '/folders/list')).toBe(1);
    vi.advanceTimersByTime(MIN);
    await call('forticloud_list_folders');
    expect(count(calls, '/folders/list')).toBe(2);
  });
  it('shares one read between concurrent calls', async () => {
    const { fn, calls } = fakeForticloud({ [`${ASSET}/folders/list`]: json(FOLDERS) });
    setFetchForTests(fn);
    await Promise.all([call('forticloud_list_folders'), call('forticloud_list_folders')]);
    expect(count(calls, '/folders/list')).toBe(1);
  });
  it('does not cache a failed read', async () => {
    let n = 0;
    const { fn, calls } = fakeForticloud({ [`${ASSET}/folders/list`]: () => (n++ === 0 ? json({}, 500) : json(FOLDERS)) });
    setFetchForTests(fn);
    expect((await call('forticloud_list_folders')).isError).toBe(true);
    expect(dataOf(await call('forticloud_list_folders')).folders).toHaveLength(1);
    await call('forticloud_list_folders');
    expect(count(calls, '/folders/list')).toBe(2);
  });
  it('forticloud_status still checks Asset Management live', async () => {
    const { fn, calls } = fakeForticloud({ [`${ASSET}/folders/list`]: json(FOLDERS), [`${FGT}/devices`]: json(DEVICES) });
    setFetchForTests(fn);
    await call('forticloud_list_folders');
    await call('forticloud_status');
    expect(count(calls, '/folders/list')).toBe(2);
  });
});

describe('sub-account cache (1 hour, shared with forticloud_list_accounts)', () => {
  it('list_accounts and the account names on device rows share one read for an hour', async () => {
    const { fn, calls } = fakeForticloud({ [`${FGT}/subaccounts`]: json(SUBACCOUNTS), [`${FGT}/devices`]: json(DEVICES) });
    setFetchForTests(fn);
    const accounts = dataOf(await call('forticloud_list_accounts'));
    expect(accounts.accounts.map((a: any) => a.name)).toEqual(['Example Account A', 'Example Account B']);
    expect(accounts.accounts[0]).toMatchObject({ accountId: 100, parentId: 0, devices: 1 });
    vi.advanceTimersByTime(59 * MIN);
    const devices = dataOf(await call('forticloud_list_devices'));
    expect(devices.devices.map((d: any) => d.account).sort()).toEqual(['Example Account A', 'Example Account B']);
    await call('forticloud_list_accounts');
    expect(count(calls, '/subaccounts')).toBe(1);
    vi.advanceTimersByTime(MIN);
    await call('forticloud_list_accounts');
    expect(count(calls, '/subaccounts')).toBe(2);
  });
  it('a failed sub-account read is not cached, by list_accounts or by the name lookup', async () => {
    let n = 0;
    const { fn, calls } = fakeForticloud({
      [`${FGT}/subaccounts`]: () => (n++ < 2 ? json({}, 500) : json(SUBACCOUNTS)),
      [`${FGT}/devices`]: json(DEVICES),
    });
    setFetchForTests(fn);
    expect((await call('forticloud_list_accounts')).isError).toBe(true);
    // The device list still answers, without account names.
    expect(dataOf(await call('forticloud_list_devices')).devices[0].account).toBeUndefined();
    expect(dataOf(await call('forticloud_list_devices')).devices.some((d: any) => d.account === 'Example Account A')).toBe(true);
    expect(dataOf(await call('forticloud_list_accounts')).accounts).toHaveLength(2);
    expect(count(calls, '/subaccounts')).toBe(3);
  });
  it('a device in an account the cached list lacks re-reads it, at most every 5 minutes', async () => {
    let devices: Record<string, unknown>[] = DEVICES;
    let subs: Record<string, unknown> = SUBACCOUNTS;
    const { fn, calls } = fakeForticloud({ [`${FGT}/subaccounts`]: () => json(subs), [`${FGT}/devices`]: () => json(devices) });
    setFetchForTests(fn);
    await call('forticloud_list_devices');
    expect(count(calls, '/subaccounts')).toBe(1);
    // A new account and a device in it.
    vi.advanceTimersByTime(6 * MIN);
    subs = { total: 3, data: [...SUBACCOUNTS.data, { oid: 300, name: 'Example Account C', parent: 0 }] };
    devices = [...DEVICES.map((d) => ({ ...d, total: 3 })), { sn: 'FGT60FTK00000003', name: 'site-c-fw', tunnelAlive: true, subAccountOid: 300, total: 3 }];
    expect(dataOf(await call('forticloud_list_devices', { account: 'account c' })).devices.map((d: any) => d.serial)).toEqual(['FGT60FTK00000003']);
    const listed = dataOf(await call('forticloud_list_accounts'));
    expect(listed.accounts.find((a: any) => a.accountId === 300)).toMatchObject({ name: 'Example Account C', devices: 1 });
    expect(count(calls, '/subaccounts')).toBe(2);
    // An account the API does not name is not asked about again within 5 minutes.
    vi.advanceTimersByTime(2 * MIN);
    devices = [...devices.map((d) => ({ ...d, total: 4 })), { sn: 'FGT60FTK00000004', tunnelAlive: true, subAccountOid: 400, total: 4 }];
    await call('forticloud_list_devices');
    await call('forticloud_list_accounts');
    expect(count(calls, '/subaccounts')).toBe(2);
  });
  it('a list shorter than its advertised total is shown but not cached', async () => {
    const { fn, calls } = fakeForticloud({ [`${FGT}/subaccounts`]: json({ ...SUBACCOUNTS, total: 5 }), [`${FGT}/devices`]: json(DEVICES) });
    setFetchForTests(fn);
    expect(dataOf(await call('forticloud_list_accounts')).accounts).toHaveLength(2);
    await call('forticloud_list_accounts');
    expect(count(calls, '/subaccounts')).toBe(2);
  });
});

describe('device status (60 s) and identity index (15 min)', () => {
  it('status is never more than a minute old', async () => {
    let online = true;
    const { fn, calls } = fakeForticloud({
      [`${FGT}/subaccounts`]: json(SUBACCOUNTS),
      [`${FGT}/devices`]: () => json([{ ...DEVICES[0], tunnelAlive: online }, DEVICES[1]]),
    });
    setFetchForTests(fn);
    expect(dataOf(await call('forticloud_list_devices', { name: 'site-a' })).devices[0].connection).toBe('online');
    online = false;
    vi.advanceTimersByTime(59_999);
    expect(dataOf(await call('forticloud_list_devices', { name: 'site-a' })).devices[0].connection).toBe('online');
    vi.advanceTimersByTime(1);
    expect(dataOf(await call('forticloud_list_devices', { name: 'site-a' })).devices[0].connection).toBe('offline');
    expect(count(calls, '/devices')).toBe(2);
  });
  it('a partial device list is shown but not cached', async () => {
    const page = Array.from({ length: 500 }, (_, i) => ({ sn: `FGT60FTK${String(i).padStart(8, '0')}`, tunnelAlive: true, total: 1200 }));
    const { fn, calls } = fakeForticloud({ [`${FGT}/subaccounts`]: json(SUBACCOUNTS), [`${FGT}/devices`]: json(page) });
    setFetchForTests(fn);
    expect(dataOf(await call('forticloud_list_devices')).complete).toBe(false);
    await call('forticloud_list_devices');
    expect(count(calls, '/devices')).toBe(4); // two pages a read (the second repeats the first), read twice
  });
  it('a failed device list is not cached', async () => {
    let n = 0;
    const { fn, calls } = fakeForticloud({ [`${FGT}/subaccounts`]: json(SUBACCOUNTS), [`${FGT}/devices`]: () => (n++ === 0 ? json({}, 500) : json(DEVICES)) });
    setFetchForTests(fn);
    expect((await call('forticloud_list_devices')).isError).toBe(true);
    expect(dataOf(await call('forticloud_list_devices')).total).toBe(2);
    await call('forticloud_list_devices');
    expect(count(calls, '/devices')).toBe(2);
  });
  it('shares one device list read between concurrent tools', async () => {
    const { fn, calls } = fakeForticloud({ [`${FGT}/subaccounts`]: json(SUBACCOUNTS), [`${FGT}/devices`]: json(DEVICES) });
    setFetchForTests(fn);
    await Promise.all([call('forticloud_list_devices'), call('forticloud_list_accounts'), call('forticloud_firmware_summary')]);
    expect(count(calls, '/devices')).toBe(1);
    expect(count(calls, '/subaccounts')).toBe(1);
  });
  it('resolves names and serials from the identity index for 15 minutes without reading the list again', async () => {
    const { fn, calls } = fakeForticloud({ [`${FGT}/subaccounts`]: json(SUBACCOUNTS), [`${FGT}/devices`]: json(DEVICES) });
    setFetchForTests(fn);
    await call('forticloud_list_devices'); // a complete read fills the index too
    vi.advanceTimersByTime(14 * MIN); // the status list has long expired
    const byName = await runWithConfig(getConfig()!, () => resolveDevice(api(), 'SITE-B-FW'));
    expect(byName).toEqual({ matches: [{ serial: 'FGT40FTK00000002', name: 'site-b-fw', model: 'FortiGate 40F', accountId: 200 }], complete: true });
    const bySerial = await resolveDevice(api(), 'fgt60ftk00000001');
    expect(bySerial.matches.map((m) => m.name)).toEqual(['site-a-fw']);
    expect(count(calls, '/devices')).toBe(1);
    // The index holds no status.
    expect(bySerial.matches[0]).not.toHaveProperty('connection');
    expect(bySerial.matches[0]).not.toHaveProperty('firmware');
    vi.advanceTimersByTime(MIN);
    await resolveDevice(api(), 'site-a-fw');
    expect(count(calls, '/devices')).toBe(2);
  });
  it('a name the index does not know triggers exactly one refresh before "not found"', async () => {
    let devices: Record<string, unknown>[] = DEVICES;
    const { fn, calls } = fakeForticloud({ [`${FGT}/subaccounts`]: json(SUBACCOUNTS), [`${FGT}/devices`]: () => json(devices) });
    setFetchForTests(fn);
    await resolveDevice(api(), 'site-a-fw');
    expect(count(calls, '/devices')).toBe(1);
    // Within the status minute, a miss still reads the list again (the cached one predates the call).
    vi.advanceTimersByTime(10_000);
    expect(await resolveDevice(api(), 'no-such-fw')).toEqual({ matches: [], complete: true });
    expect(count(calls, '/devices')).toBe(2);
    // A device added since the index was built is found by that refresh.
    devices = [...DEVICES.map((d) => ({ ...d, total: 3 })), { sn: 'FGT60FTK00000003', name: 'site-c-fw', model: 'FortiGate 60F', tunnelAlive: true, subAccountOid: 100, total: 3 }];
    vi.advanceTimersByTime(MIN);
    expect((await resolveDevice(api(), 'site-c-fw')).matches.map((m) => m.serial)).toEqual(['FGT60FTK00000003']);
    expect(count(calls, '/devices')).toBe(3);
    // A cold index read during the call is already fresh: no second read for a miss.
    clearCaches();
    expect((await resolveDevice(api(), 'still-missing')).matches).toEqual([]);
    expect(count(calls, '/devices')).toBe(4);
  });
  it('a partial list is not kept as the index, and says so', async () => {
    const page = Array.from({ length: 500 }, (_, i) => ({ sn: `FGT60FTK${String(i).padStart(8, '0')}`, name: `fw-${i}`, tunnelAlive: true, total: 1200 }));
    const { fn, calls } = fakeForticloud({ [`${FGT}/devices`]: json(page) });
    setFetchForTests(fn);
    expect(await resolveDevice(api(), 'fw-3')).toMatchObject({ complete: false });
    await resolveDevice(api(), 'fw-3');
    expect(count(calls, '/devices')).toBe(4);
  });
  it('per-device tools show fresh status; when the list fails, identity comes from the index without status', async () => {
    let fail = false;
    const { fn, calls } = fakeForticloud({
      [`${FGT}/subaccounts`]: json(SUBACCOUNTS),
      [`${FGT}/devices`]: () => (fail ? json({}, 500) : json(DEVICES)),
    });
    setFetchForTests(fn);
    const live = await deviceInfo(api(), 'FGT40FTK00000002');
    expect(live).toMatchObject({ known: true, row: { name: 'site-b-fw', connection: 'offline', firmware: '7.0.15', account: 'Example Account B' } });
    fail = true;
    vi.advanceTimersByTime(MIN);
    const fallback = await deviceInfo(api(), 'FGT40FTK00000002');
    expect(fallback.known).toBe(true);
    expect(fallback.row).toEqual({ serial: 'FGT40FTK00000002', name: 'site-b-fw', model: 'FortiGate 40F', account: 'Example Account B', accountId: 200 });
    expect(fallback.note).toMatch(/could not be read.*HTTP 500.*connection and firmware are not shown/s);
    expect(count(calls, '/devices')).toBe(2);
    expect((await deviceInfo(api(), 'FGT60FTK99999999')).known).toBe(false);
  });
});

describe('per-credential keys', () => {
  it('another API user or password gets its own caches', async () => {
    const { fn, calls } = fakeForticloud({
      [`${FGT}/subaccounts`]: json(SUBACCOUNTS),
      [`${FGT}/devices`]: json(DEVICES),
      [`${ASSET}/folders/list`]: json(FOLDERS),
    });
    setFetchForTests(fn);
    const base = getConfig()!;
    const configs = [base, { ...base, apiPassword: 'Another-Passw0rd!' }, { ...base, apiId: 'OTHERUSER00000000000' }];
    for (const c of configs) {
      await runWithConfig(c, () => call('forticloud_list_accounts'));
      await runWithConfig(c, () => call('forticloud_list_folders'));
    }
    for (const c of configs) {
      await runWithConfig(c, () => call('forticloud_list_accounts'));
      await runWithConfig(c, () => call('forticloud_list_folders'));
    }
    expect(count(calls, '/subaccounts')).toBe(3);
    expect(count(calls, '/devices')).toBe(3);
    expect(count(calls, '/folders/list')).toBe(3);
    expect(new Set(configs.map((c) => makeApi(c).cacheKey)).size).toBe(3);
  });
});
