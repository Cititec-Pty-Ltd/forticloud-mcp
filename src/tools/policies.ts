import type { Api } from '../client.js';
import { MAX_NESTED } from '../fortios.js';
import { checkSerial, timeIn } from './format.js';
import { isPrivate, parseFortiosNet, subnetText } from './ip.js';
import { checkVdom, cutInfo, deviceInfo } from './network.js';
import { get, isLegacySdwan, notTried } from './routing.js';
import type { Ctx, Got } from './routing.js';
import { clean, compact, num } from './shared.js';
import type { ToolSpec } from './spec.js';

/**
 * forticloud_get_firewall_policies: one FortiGate's firewall policies, read live through FortiGate
 * Cloud, with every source and destination address resolved (address groups opened, country objects
 * shown with their country), and per inbound policy (accepting traffic that arrives on a WAN-facing
 * interface, a zone that holds one, or "any") how its source is restricted: any address, a country
 * list, an internet service, specific addresses, or a mix.
 *
 * FortiOS reads: 8, plus 2 when a policy names an IPv6 address object (10 at most). The policy read
 * goes first and alone (if the device does not answer, nothing else is tried); then interfaces,
 * zones, SD-WAN settings, VIPs, VIP groups, address objects and address groups at once; then the IPv6 objects when needed. Each
 * read reports on its own, as in forticloud_get_routing; after a 429 no further read is started.
 * Only the fields on each endpoint's allowlist (src/fortios.ts) are kept.
 */

type Raw = Record<string, unknown>;

const text = (v: unknown, max = 120) => clean(v, max);
const list = (v: unknown): Raw[] => (Array.isArray(v) ? (v as Raw[]).filter((x) => !!x && typeof x === 'object') : []);
/** Names from a FortiOS list of {name} (or a plain space-separated string, on versions where it is one). */
const names = (v: unknown): string[] =>
  typeof v === 'string'
    ? v.split(/\s+/).map((x) => text(x, 80)).filter((x): x is string => !!x)
    : list(v).map((x) => text(x.name, 80)).filter((x): x is string => !!x);
const on = (v: unknown) => v === 'enable';
const isAny = (n: string) => n.toLowerCase() === 'all' || n.toLowerCase() === 'any';
const plural = (n: number, word: string, many = `${word}s`) => `${n} ${n === 1 ? word : many}`;
const firstN = (xs: string[], n: number) => `${xs.slice(0, n).join(', ')}${xs.length > n ? ` and ${xs.length - n} more` : ''}`;

/** The reads this tool makes, by the label each section reports. */
const READ = {
  policies: 'cmdb firewall/policy',
  interfaces: 'cmdb system/interface',
  zones: 'cmdb system/zone',
  vips: 'cmdb firewall/vip',
  vipGroups: 'cmdb firewall/vipgrp',
  sdwan: 'cmdb system/sdwan',
  sdwanLegacy: 'cmdb system/virtual-wan-link',
  addresses: 'cmdb firewall/address',
  groups: 'cmdb firewall/addrgrp',
  addresses6: 'cmdb firewall/address6',
  groups6: 'cmdb firewall/addrgrp6',
} as const;

const whole = (g: Got | undefined) => !!g && g.ok && !g.res.truncated && !g.res.nestedCut;
const failText = (g: Got) => (g.ok ? 'it was cut' : `${g.fail.reason}${g.httpStatus ? `, HTTP ${g.httpStatus}` : ''}`);

// --- Address objects ---------------------------------------------------------------------------------

type Obj =
  | { kind: 'geography'; country?: string }
  | { kind: 'address'; text?: string; type?: string }
  | { kind: 'all'; text: string }
  | { kind: 'group'; members: string[]; excluded: string[]; cut: boolean }
  | { kind: 'vip'; text: string };

interface Book {
  objects: Map<string, Obj>;
  /** False when an address or group read failed or was cut, so a missing name is unknown, not "not an address". */
  complete: boolean;
}

function addressObj(r: Raw, v6: boolean): Obj {
  const type = text(r.type, 20);
  if (type === 'geography') return { kind: 'geography', country: text(r.country, 10) };
  const t =
    type === 'iprange'
      ? `${text(r['start-ip'], 45)}-${text(r['end-ip'], 45)}`
      : type === 'fqdn'
        ? text(r.fqdn, 100)
        : v6
          ? text(r.ip6, 60)
          : type === undefined || type === 'ipmask'
            ? subnetText(r.subnet)
            : undefined;
  // An object that covers every address is "all", whatever it is called.
  if (t === '0.0.0.0/0' || t === '::/0' || t === '0.0.0.0-255.255.255.255' || (v6 && /^::\/0$/.test(String(r.ip6 ?? '').trim())))
    return { kind: 'all', text: t ?? '::/0' };
  return { kind: 'address', text: t, type };
}

function vipText(r: Raw): string {
  const mapped = list(r.mappedip)
    .map((m) => text(m.range, 60))
    .filter(Boolean)
    .join(', ');
  const ports = on(r.portforward) ? ` ${text(r.protocol, 10) ?? 'tcp'} ${text(r.extport, 20)} -> ${text(r.mappedport, 20)}` : '';
  return `VIP ${text(r.extip, 60) ?? '?'}${text(r.extintf, 40) ? ` on ${text(r.extintf, 40)}` : ''} -> ${mapped || '?'}${ports}`;
}

function buildBook(addr: Got | undefined, groups: Got | undefined, vips: Got | undefined, v6: boolean, vipGroups?: Got): Book {
  const objects = new Map<string, Obj>();
  if (vips?.ok) for (const r of vips.res.rows) if (text(r.name, 80)) objects.set(text(r.name, 80)!, { kind: 'vip', text: vipText(r) });
  // A VIP group opens to its VIPs like an address group.
  if (vipGroups?.ok)
    for (const r of vipGroups.res.rows)
      if (text(r.name, 80)) objects.set(text(r.name, 80)!, { kind: 'group', members: names(r.member), excluded: [], cut: list(r.member).length >= MAX_NESTED });
  if (addr?.ok) for (const r of addr.res.rows) if (text(r.name, 80)) objects.set(text(r.name, 80)!, addressObj(r, v6));
  if (groups?.ok)
    for (const r of groups.res.rows)
      if (text(r.name, 80)) {
        const members = names(r.member);
        const excluded = on(r.exclude) ? names(r['exclude-member']) : [];
        // A member list at the cap may have been cut: members past it are not known.
        objects.set(text(r.name, 80)!, { kind: 'group', members, excluded, cut: list(r.member).length >= MAX_NESTED || list(r['exclude-member']).length >= MAX_NESTED });
      }
  return { objects, complete: whole(addr) && whole(groups) };
}

interface Resolved {
  /** A plain "all" (or an object covering every address) outside any group with exclusions. */
  any: boolean;
  countries: Set<string>;
  specific: Set<string>;
  unknown: Set<string>;
  vips: Set<string>;
  /** Groups whose member list may have been cut. */
  cut: Set<string>;
  /** Groups that hold "all" and exclude members: each is every address except its excluded members. */
  exceptGroups: { name: string; excluded: string[] }[];
}

const emptyResolved = (): Resolved => ({ any: false, countries: new Set(), specific: new Set(), unknown: new Set(), vips: new Set(), cut: new Set(), exceptGroups: [] });

/**
 * Opens groups (to depth 8) and sorts each address into any, a country, specific addresses or unknown.
 * A group with excluded members is resolved on its own, so its exclusions apply to it only.
 */
function resolve(list_: string[], book: Book, depth = 0, seen: Set<string> = new Set()): Resolved {
  const out = emptyResolved();
  const merge = (r: Resolved, keepAny: boolean) => {
    if (keepAny && r.any) out.any = true;
    for (const k of ['countries', 'specific', 'unknown', 'vips', 'cut'] as const) for (const x of r[k]) out[k].add(x);
    out.exceptGroups.push(...r.exceptGroups);
  };
  for (const name of list_) {
    if (isAny(name)) {
      out.any = true;
      continue;
    }
    if (name.toLowerCase() === 'none') continue;
    const o = book.objects.get(name);
    if (!o) {
      out.unknown.add(name);
      continue;
    }
    if (depth > 8 || seen.has(name)) continue;
    if (o.kind === 'geography') out.countries.add(o.country ?? `${name} (country not set)`);
    else if (o.kind === 'all') out.any = true;
    else if (o.kind === 'address') out.specific.add(o.text ? `${name} (${o.text})` : name);
    else if (o.kind === 'vip') out.vips.add(`${name} (${o.text})`);
    else {
      if (o.cut) out.cut.add(name);
      const inner = resolve(o.members, book, depth + 1, new Set(seen).add(name));
      if (o.excluded.length && inner.any) {
        // Every address except the excluded members (any other members are inside "all" already).
        out.exceptGroups.push({ name, excluded: o.excluded });
        merge({ ...inner, any: false, countries: new Set(), specific: new Set() }, false);
      } else merge(inner, true);
    }
  }
  return out;
}

/** An address name with what it is, for display ("AU-only (country AU)", "web (VIP 203.0.113.5 -> 10.0.0.5)"). */
function show(name: string, book: Book): string {
  if (isAny(name)) return name;
  const o = book.objects.get(name);
  if (!o) return name;
  if (o.kind === 'geography') return `${name} (country ${o.country ?? 'not set'})`;
  if (o.kind === 'address') return o.text && o.text !== name ? `${name} (${o.text})` : name;
  if (o.kind === 'vip') return `${name} (${o.text})`;
  if (o.kind === 'all') return `${name} (all addresses: ${o.text})`;
  // A group of VIPs shows each port forward.
  if (o.members.length && o.members.every((m) => book.objects.get(m)?.kind === 'vip'))
    return `${name} (VIP group: ${o.members.slice(0, 20).map((m) => show(m, book)).join('; ')}${o.members.length > 20 ? `; and ${o.members.length - 20} more` : ''})`;
  return `${name} (group: ${firstN(o.members, 8)}${o.excluded.length ? `; excluding ${firstN(o.excluded, 5)}` : ''})`;
}

// --- Source verdict ----------------------------------------------------------------------------------

type Restriction = 'any' | 'any-except' | 'country' | 'internet-service' | 'specific' | 'mixed' | 'none' | 'unknown';

interface SourceVerdict {
  sourceRestriction: Restriction;
  countries?: string[];
  excludedCountries?: string[];
  reason: string;
}

function sourceVerdict(sources: string[], negate: boolean, book: Book, label = ''): SourceVerdict {
  const r = resolve(sources.length ? sources : ['all'], book);
  const countries = [...r.countries].sort();
  const specific = [...r.specific];
  const countryOf = (x: string) => {
    const o = book.objects.get(x);
    return o?.kind === 'geography' ? (o.country ?? '?') : undefined;
  };
  // "all" wins over anything else; otherwise one unresolved source, or a group whose members may be
  // cut, makes the answer unknown.
  if (!r.any && (r.unknown.size || r.cut.size))
    return {
      sourceRestriction: 'unknown',
      reason: r.cut.size
        ? `${label}group ${firstN([...r.cut], 5)} has more members than this tool reads (${MAX_NESTED}), so its other members are not known`
        : `${label}source ${firstN([...r.unknown], 5)} could not be resolved${book.complete ? ' (not an address object or group this tool reads; it may be a dynamic or external object)' : ' (the address objects or groups could not be read in full)'}`,
    };
  if (negate) {
    if (r.any) return { sourceRestriction: 'none', reason: `${label}source is negated "all", so the policy matches no address` };
    if (r.exceptGroups.length)
      return { sourceRestriction: 'unknown', reason: `${label}a negated source holds group ${r.exceptGroups.map((g) => g.name).join(', ')}, which excludes members; check it by hand` };
    return {
      sourceRestriction: 'any-except',
      countries: countries.length ? countries : undefined,
      reason: `${label}any address except ${firstN([...countries.map((c) => `country ${c}`), ...specific], 8)} (source negated)`,
    };
  }
  if (r.any) return { sourceRestriction: 'any', reason: `${label}any address (source "all" or an object covering every address)` };
  if (r.exceptGroups.length) {
    // The union of the sources: an address is left out only if every exclusion group leaves it out
    // and no other source allows it.
    const sets = r.exceptGroups.map((g) => new Set(g.excluded));
    const both = [...sets[0]].filter((x) => sets.every((st) => st.has(x)));
    const left = both.filter((x) => !(countryOf(x) && r.countries.has(countryOf(x)!)));
    const excludedCountries = left.map(countryOf).filter((x): x is string => !!x).sort();
    return {
      sourceRestriction: left.length ? 'any-except' : 'any',
      excludedCountries: excludedCountries.length ? excludedCountries : undefined,
      reason: left.length
        ? `${label}any address except ${firstN(left.map((x) => show(x, book)), 8)} (excluded by group ${r.exceptGroups.map((g) => g.name).join(', ')})${specific.length ? '; specific sources may allow some of those back' : ''}`
        : `${label}any address: the excluded members are allowed back by another source`,
    };
  }
  if (countries.length && !specific.length)
    return { sourceRestriction: 'country', countries, reason: `${label}only from ${plural(countries.length, 'country', 'countries')}: ${countries.join(', ')}` };
  if (specific.length && !countries.length)
    return { sourceRestriction: 'specific', reason: `${label}only from specific addresses: ${firstN(specific, 8)}` };
  if (specific.length && countries.length)
    return { sourceRestriction: 'mixed', countries, reason: `${label}from countries ${countries.join(', ')} and specific addresses ${firstN(specific, 5)}` };
  return { sourceRestriction: 'unknown', reason: `${label}source ${firstN(sources, 5)} could not be resolved` };
}

// --- The tool ----------------------------------------------------------------------------------------

async function getFirewallPolicies(args: Raw, api: Api) {
  const sn = checkSerial(args.serial);
  const vdom = checkVdom(args.vdom);
  const onlyId = num(args.policy_id);
  const inboundOnly = args.inbound_only === true;
  const maxRows = num(args.max_rows) ?? 100;
  const device = await deviceInfo(api, sn);
  const ctx: Ctx = { api, sn, vdom, meta: {}, answered: 0 };

  // The policy read goes first, alone: if the device does not answer at all, nothing else is tried.
  const polGot = await get(ctx, 'policiesFull', READ.policies);
  if (!polGot.ok && polGot.fail.reason === 'rate_limited') throw ctx.rateLimit!;
  const down = !polGot.ok && polGot.deviceDown;
  const skip = (read: string) => notTried(read, `not tried: the ${READ.policies} read failed, so the device is probably not reachable through FortiGate Cloud`);
  // SD-WAN settings come from system/virtual-wan-link on FortiOS 6.2 and older.
  const legacy = isLegacySdwan(ctx.meta.version);
  const sdwanRead = legacy ? READ.sdwanLegacy : READ.sdwan;
  const [ifGot, zoneGot, sdwanGot, vipGot, vgrpGot, addrGot, grpGot] =
    down || !polGot.ok
      ? [READ.interfaces, READ.zones, sdwanRead, READ.vips, READ.vipGroups, READ.addresses, READ.groups].map((r) =>
          down ? skip(r) : notTried(r, `not tried: the ${READ.policies} read failed (${failText(polGot)})`)
        )
      : await Promise.all([
          get(ctx, 'adminInterfaces', READ.interfaces),
          get(ctx, 'zones', READ.zones),
          get(ctx, legacy ? 'sdwanLegacy' : 'sdwanConfig', sdwanRead),
          get(ctx, 'vips', READ.vips),
          get(ctx, 'vipGroups', READ.vipGroups),
          get(ctx, 'addresses', READ.addresses),
          get(ctx, 'addressGroups', READ.groups),
        ]);
  if (ctx.answered === 0 && ctx.rateLimit) throw ctx.rateLimit;

  const rows = polGot.ok ? polGot.res.rows : [];
  const uses6 = rows.some((p) => [...names(p.srcaddr6), ...names(p.dstaddr6)].some((n) => !isAny(n) && n.toLowerCase() !== 'none'));
  const [addr6Got, grp6Got] = uses6 && polGot.ok ? await Promise.all([get(ctx, 'addresses6', READ.addresses6), get(ctx, 'addressGroups6', READ.groups6)]) : [undefined, undefined];

  const book = buildBook(addrGot, grpGot, vipGot, false, vgrpGot);
  const book6 = buildBook(addr6Got, grp6Got, undefined, true);

  // WAN-facing interfaces: role wan or a public IPv4 address; and zones that hold one.
  const wan = new Map<string, string>();
  if (ifGot.ok)
    for (const r of ifGot.res.rows) {
      const name = text(r.name, 40);
      if (!name) continue;
      const ip = parseFortiosNet(r.ip);
      if (text(r.role, 20) === 'wan') wan.set(name, 'role wan');
      else if (ip && ip.ip !== 0 && !isPrivate(ip.ip)) wan.set(name, 'public IPv4 address');
    }
  if (zoneGot.ok)
    for (const z of zoneGot.res.rows) {
      const members = list(z.interface).map((m) => text(m['interface-name'], 40)).filter((x): x is string => !!x);
      const hit = members.find((m) => wan.has(m));
      if (hit && text(z.name, 40)) wan.set(text(z.name, 40)!, `zone holding ${hit}`);
    }
  // SD-WAN zones (SDWAN, virtual-wan-link, ...) that hold a WAN-facing member. A member with no zone
  // is in virtual-wan-link. Overlay zones of IPsec tunnels only are not WAN-facing.
  if (sdwanGot.ok) {
    const held = new Map<string, string[]>();
    for (const m of list(sdwanGot.res.rows[0]?.members)) {
      const iface = text(m.interface, 40);
      const zone = text(m.zone, 40) || 'virtual-wan-link';
      if (iface && wan.has(iface)) held.set(zone, [...(held.get(zone) ?? []), iface]);
    }
    for (const [zone, members] of held) if (!wan.has(zone)) wan.set(zone, `SD-WAN zone holding ${[...new Set(members)].join(', ')}`);
  } else if (sdwanGot.fail.reason !== 'not_supported') wan.set('virtual-wan-link', 'the default SD-WAN zone (SD-WAN settings not read)');
  const interfacesKnown = ifGot.ok && whole(ifGot);

  const policies = rows.map((p, index) => {
    const from = names(p.srcintf);
    const to = names(p.dstintf);
    const src = names(p.srcaddr);
    const dst = names(p.dstaddr);
    const src6 = names(p.srcaddr6);
    const dst6 = names(p.dstaddr6);
    const isrc = on(p['internet-service-src']);
    const enabled = p.status !== 'disable';
    const accept = text(p.action, 10) === 'accept';
    const wanFrom = from.filter((i) => isAny(i) || wan.has(i));
    const vipsHit = [...resolve(dst, book).vips];
    // Inbound: accepts traffic arriving on a WAN-facing interface (or any); without the interface
    // roles, only "any" and policies to a VIP are taken as inbound.
    const inbound = enabled && accept && (wanFrom.length > 0 || (!interfacesKnown && vipsHit.length > 0));
    const row = compact({
      order: index + 1,
      id: num(p.policyid),
      name: text(p.name, 80),
      status: text(p.status, 10),
      action: text(p.action, 10),
      from,
      to,
      sources: src.map((n) => show(n, book)),
      sourceNegate: on(p['srcaddr-negate']) ? true : undefined,
      sources6: src6.length && !(src6.length === 1 && src6[0].toLowerCase() === 'none') ? src6.map((n) => show(n, book6)) : undefined,
      internetServiceSource: isrc ? names(p['internet-service-src-name']) : undefined,
      internetServiceSourceNegate: isrc && on(p['internet-service-src-negate']) ? true : undefined,
      destinations: on(p['internet-service']) ? undefined : dst.map((n) => show(n, book)),
      destinationNegate: on(p['dstaddr-negate']) ? true : undefined,
      destinations6: dst6.length && !(dst6.length === 1 && dst6[0].toLowerCase() === 'none') ? dst6.map((n) => show(n, book6)) : undefined,
      internetServices: on(p['internet-service']) ? names(p['internet-service-name']) : undefined,
      services: on(p['internet-service']) ? undefined : names(p.service),
      serviceNegate: on(p['service-negate']) ? true : undefined,
      schedule: text(p.schedule, 40),
      nat: on(p.nat) ? (on(p.ippool) ? `pool ${names(p.poolname).join(', ')}` : 'interface address') : undefined,
      users: names(p.users).length ? names(p.users) : undefined,
      groups: names(p.groups).length ? names(p.groups) : undefined,
      geoipMatch: text(p['geoip-match'], 30),
      securityProfiles: on(p['utm-status'])
        ? compact({
            inspection: text(p['inspection-mode'], 10),
            antivirus: text(p['av-profile'], 40),
            webFilter: text(p['webfilter-profile'], 40),
            ips: text(p['ips-sensor'], 40),
            applicationControl: text(p['application-list'], 40),
          })
        : undefined,
      log: text(p.logtraffic, 10),
      comment: text(p.comments, 200),
      inbound: inbound ? true : undefined,
    });
    let verdict: (SourceVerdict & { sourceRestriction6?: Restriction; reason6?: string; countries6?: string[] }) | undefined;
    if (inbound) {
      if (isrc) {
        const svc = names(p['internet-service-src-name']);
        verdict = on(p['internet-service-src-negate'])
          ? { sourceRestriction: 'any-except', reason: `any source except internet services ${firstN(svc, 5)}` }
          : { sourceRestriction: 'internet-service', reason: `only from internet services ${firstN(svc, 8)}` };
      } else verdict = sourceVerdict(src, on(p['srcaddr-negate']), book);
      if (row.sources6) {
        const v6 = sourceVerdict(src6, on(p['srcaddr-negate']), book6, 'IPv6: ');
        verdict = { ...verdict, sourceRestriction6: v6.sourceRestriction, countries6: v6.countries, reason6: v6.reason };
      }
    }
    const inboundRow = inbound
      ? compact({
          order: index + 1,
          id: row.id,
          name: row.name,
          from: wanFrom.length ? wanFrom.map((i) => (isAny(i) ? 'any interface' : `${i} (${wan.get(i)})`)) : from,
          to,
          sourceRestriction: verdict!.sourceRestriction,
          countries: verdict!.countries,
          excludedCountries: verdict!.excludedCountries,
          sourceRestriction6: verdict!.sourceRestriction6,
          countries6: verdict!.countries6,
          reason: [verdict!.reason, verdict!.reason6].filter(Boolean).join('; '),
          sources: row.sources,
          portForwards: vipsHit.length ? vipsHit : undefined,
          destinations: vipsHit.length ? undefined : row.destinations,
          services: row.services ?? row.internetServices,
          schedule: row.schedule,
          geoipMatch: row.geoipMatch,
        })
      : undefined;
    return { row, inboundRow };
  });

  const chosen = policies.filter(({ row, inboundRow }) => (onlyId === undefined || row.id === onlyId) && (!inboundOnly || inboundRow));
  const inbound = policies.filter((p) => p.inboundRow && (onlyId === undefined || p.row.id === onlyId)).map((p) => p.inboundRow!);
  const count = (r: Restriction) => inbound.filter((i) => i.sourceRestriction === r || i.sourceRestriction6 === r).length;

  // How to see the policies left out: only the options not already in use.
  const moreHint = () => {
    const tips = [...(maxRows < 500 ? ['raise max_rows (up to 500)'] : []), ...(inboundOnly ? [] : ['set inbound_only']), 'ask for one policy_id'];
    return tips.length > 1 ? `${tips.slice(0, -1).join(', ')} or ${tips[tips.length - 1]}` : tips[0];
  };

  const reads = [polGot, ifGot, zoneGot, sdwanGot, vipGot, vgrpGot, addrGot, grpGot, ...(addr6Got ? [addr6Got] : []), ...(grp6Got ? [grp6Got] : [])];
  const unread = reads.filter((x): x is Extract<Got, { ok: false }> => !x.ok);
  const truncated = reads.filter((x) => x.ok && (x.res.truncated || x.res.nestedCut)).map((x) => x.read);

  const caveats: string[] = [];
  if (polGot.ok && !interfacesKnown)
    caveats.push(`The interfaces could not be read in full (${failText(ifGot)}), so only policies from "any" or to a VIP are taken as inbound.`);
  if (polGot.ok && !zoneGot.ok) caveats.push(`The zones could not be read (${failText(zoneGot)}), so a zone holding a WAN interface is not taken as WAN-facing.`);
  if (polGot.ok && !sdwanGot.ok && sdwanGot.fail.reason !== 'not_supported')
    caveats.push(`The SD-WAN settings could not be read (${failText(sdwanGot)}), so only virtual-wan-link is taken as a WAN-facing SD-WAN zone; a policy from another SD-WAN zone may be missing from inbound.`);
  if (polGot.ok && !vgrpGot.ok && vgrpGot.fail.reason !== 'not_supported') caveats.push(`The VIP groups could not be read (${failText(vgrpGot)}), so a VIP group shows by name only.`);
  if (polGot.ok && !book.complete) caveats.push('The address objects or groups could not be read in full, so some sources are unknown.');
  if (inbound.some((i) => i.countries?.length))
    caveats.push('A country object matches by FortiGuard\'s IP geolocation (geoip-match: physical location by default, or registered location), so it is not exact.');
  caveats.push('Policies are listed in FortiOS order, the order traffic is matched; a policy above one listed here may already allow or deny the same traffic. Local-in policies (traffic to the FortiGate itself) are in forticloud_get_admin_access. Proxy and multicast policies and central SNAT are not read.');

  const summaryText = polGot.ok
    ? `${plural(rows.length, 'policy', 'policies')}; ${plural(inbound.length, 'inbound policy', 'inbound policies')} (enabled, accept, from a WAN-facing interface${interfacesKnown ? '' : ' (interfaces not known)'}): ${count('any')} open to any source, ${count('country')} limited to countries, ${count('internet-service')} limited to internet services, ${count('specific')} limited to specific addresses, ${count('mixed')} mixed, ${count('any-except')} any except a list, ${count('unknown')} unknown. WAN-facing: ${[...wan.keys()].join(', ') || 'none found'}.`
    : `The firewall policies could not be read (${failText(polGot)}).`;

  return compact({
    device: compact({ serial: sn, name: device.row.name, account: device.row.account, model: device.row.model, firmware: device.row.firmware, fortigateCloudConnection: device.row.connection }),
    fortios: compact({ version: ctx.meta.version, build: ctx.meta.build, vdom: ctx.meta.vdom ?? vdom }),
    readAt: timeIn(Date.now()),
    note: device.note,
    warning:
      device.row.connection === 'offline'
        ? 'FortiGate Cloud shows this device offline (management tunnel down); the FortiOS reads go through that tunnel and may fail.'
        : undefined,
    complete: unread.length || truncated.length ? false : undefined,
    unreadable: unread.length ? unread.map((x) => compact({ read: x.fail.read, reason: x.fail.reason, httpStatus: x.httpStatus, retryAfterSeconds: x.fail.retryAfterSeconds })) : undefined,
    truncatedReads: truncated.length ? truncated : undefined,
    rateLimited: ctx.rateLimit
      ? {
          retryAfterSeconds: ctx.rateLimit.retryAfterSeconds,
          note: `FortiCloud rate-limited a read, so no further reads were made; the reads marked rate_limited are missing. Try again in ${ctx.rateLimit.retryAfterSeconds} s for them.`,
        }
      : undefined,
    summary: compact({
      text: summaryText,
      inbound: inbound.length ? inbound.slice(0, 100) : undefined,
      inboundShown: inbound.length > 100 ? `first 100 of ${inbound.length}; set inbound_only with a lower max_rows, or policy_id, to see the rest` : undefined,
      caveats,
      note: 'sourceRestriction: any = source "all" (open to the internet); country = only country (geography) address objects; internet-service = only FortiGuard internet services; specific = only subnets, ranges or FQDNs; mixed = countries and specific addresses; any-except = a negated source, or a group that excludes members; none = negated "all" (matches nothing); unknown = a source could not be resolved.',
    }),
    wanFacing: wan.size ? Object.fromEntries(wan) : undefined,
    policies: polGot.ok
      ? compact({
          source: READ.policies,
          total: rows.length,
          shown: chosen.length > maxRows ? `${maxRows} of ${chosen.length}; ${moreHint()}` : undefined,
          ...cutInfo([[polGot.read, polGot.res], ...(addrGot.ok ? [[addrGot.read, addrGot.res] as [string, typeof addrGot.res]] : []), ...(grpGot.ok ? [[grpGot.read, grpGot.res] as [string, typeof grpGot.res]] : [])]),
          policies: chosen.slice(0, maxRows).map((p) => p.row),
        })
      : compact({ ...polGot.fail, httpStatus: polGot.httpStatus, note: 'unavailable' }),
  });
}

export const POLICY_SPECS: ToolSpec[] = [
  {
    name: 'forticloud_get_firewall_policies',
    description:
      "One FortiGate's firewall policies, read live through FortiGate Cloud (read-only FortiOS API), in match order, with source and destination addresses resolved: address groups opened, country (geography) objects shown with their country, VIPs shown as port forwards. summary.inbound: every enabled accept policy from a WAN-facing interface (role wan or a public address, a zone holding one, or any) with sourceRestriction: any (source all, open to the internet), country (only country objects; the countries listed), internet-service, specific (subnets, ranges, FQDNs), mixed, any-except (negated source or a group with excluded members), none or unknown, with the reason, port forwards, services and schedule. Use it to check 'allow only AU' style restrictions. Per policy also: interfaces, IPv6 addresses, internet services, services, schedule, NAT, users and groups, security profiles, logging and comment. Each read reports on its own when it is not supported, denied (with the HTTP status), rate limited or truncated.",
    params: {
      serial: { type: 'string', description: 'The FortiGate serial number, e.g. FGT60FTK00000000.', required: true, maxLength: 40 },
      vdom: { type: 'string', description: 'The VDOM, on a FortiGate with VDOMs (default: the root VDOM).', maxLength: 31 },
      policy_id: { type: 'int', description: 'Only this policy ID.', min: 0, max: 1_000_000 },
      inbound_only: { type: 'boolean', description: 'List only the inbound policies (summary.inbound is always given).', default: false },
      max_rows: { type: 'int', description: 'Most policies listed (1-500); the summary covers them all.', min: 1, max: 500, default: 100 },
    },
    run: getFirewallPolicies,
  },
];
