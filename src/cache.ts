import { createHash } from 'node:crypto';

/** Expired entries are swept on insert, but at most this often. */
export const SWEEP_INTERVAL_MS = 60_000;

/** A cache key for one set of credentials and endpoints: a SHA-256 digest, so no credential is ever held as a key. */
export function credentialKey(parts: readonly string[]): string {
  return createHash('sha256').update(JSON.stringify(parts)).digest('hex');
}

interface Entry<T> {
  /** When the load started: an entry's age is never understated. */
  at: number;
  value: Promise<T>;
  /** Settled with a value that was kept. */
  ok?: boolean;
}

export interface TtlCacheOptions<T> {
  ttlMs: number;
  /** Most entries kept; the oldest are dropped first. */
  maxEntries: number;
  /** A loaded value is cached only when this says so (a partial answer is returned but not kept). */
  keep?: (value: T) => boolean;
}

/**
 * Loads on a miss and keeps the answer for ttlMs. Callers asking while a load
 * is in flight share it. A load that fails, or whose value `keep` rejects, is
 * dropped as soon as it settles, so errors and partial answers are never
 * served from the cache.
 */
export class TtlCache<T> {
  private readonly entries = new Map<string, Entry<T>>();
  private lastSweep = 0;

  constructor(private readonly options: TtlCacheOptions<T>) {}

  get ttlMs(): number {
    return this.options.ttlMs;
  }

  /**
   * The cached or in-flight value for key, or a new load. `maxAgeMs` asks for
   * something younger than the TTL; `hit` says whether a stored value was used.
   */
  lookup(key: string, load: () => Promise<T>, maxAgeMs = this.options.ttlMs): { value: Promise<T>; hit: boolean; at: number } {
    const now = Date.now();
    const hit = this.entries.get(key);
    if (hit && now - hit.at < Math.min(maxAgeMs, this.options.ttlMs)) return { value: hit.value, hit: true, at: hit.at };
    return { value: this.start(key, load, now), hit: false, at: now };
  }

  get(key: string, load: () => Promise<T>, maxAgeMs?: number): Promise<T> {
    return this.lookup(key, load, maxAgeMs).value;
  }

  /** The fresh value for key (waiting for one in flight), or undefined; never starts a load. */
  async peek(key: string): Promise<T | undefined> {
    const hit = this.entries.get(key);
    if (!hit || Date.now() - hit.at >= this.options.ttlMs) return undefined;
    return hit.value.catch(() => undefined);
  }

  /** Stores a value that is already known (another load produced it). */
  set(key: string, value: T, at = Date.now()): void {
    if (this.options.keep && !this.options.keep(value)) return;
    this.insert(key, { at, value: Promise.resolve(value), ok: true }, Date.now());
  }

  delete(key: string): void {
    this.entries.delete(key);
  }

  clear(): void {
    this.entries.clear();
    this.lastSweep = 0;
  }

  get size(): number {
    return this.entries.size;
  }

  private start(key: string, load: () => Promise<T>, now: number): Promise<T> {
    const value = load();
    const entry: Entry<T> = { at: now, value };
    // A refresh asked for before the TTL ran out (maxAgeMs) replaces a value still good.
    const previous = this.entries.get(key);
    this.insert(key, entry, now);
    const drop = () => {
      if (this.entries.get(key) !== entry) return;
      this.entries.delete(key);
      // A failed or partial refresh does not throw away that value.
      if (previous?.ok && Date.now() - previous.at < this.options.ttlMs) this.entries.set(key, previous);
    };
    value.then((v) => {
      if (this.options.keep && !this.options.keep(v)) drop();
      else entry.ok = true;
    }, drop);
    return value;
  }

  private insert(key: string, entry: Entry<T>, now: number): void {
    if (now - this.lastSweep >= SWEEP_INTERVAL_MS) {
      this.lastSweep = now;
      for (const [k, e] of this.entries) if (now - e.at >= this.options.ttlMs) this.entries.delete(k);
    }
    // Re-inserting moves the key to the end, so Map order stays oldest first.
    this.entries.delete(key);
    this.entries.set(key, entry);
    while (this.entries.size > this.options.maxEntries) {
      const oldest = this.entries.keys().next().value as string;
      this.entries.delete(oldest);
    }
  }
}
