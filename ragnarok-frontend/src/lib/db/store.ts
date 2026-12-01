import { readFileSync } from "fs";
import path from "path";
import postgres from "postgres";

export type Collection =
  | "scans"
  | "entitlements"
  | "verifications"
  | "processed_checkouts"
  | "subscription_confirmations";

const COLLECTIONS: ReadonlySet<Collection> = new Set([
  "scans",
  "entitlements",
  "verifications",
  "processed_checkouts",
  "subscription_confirmations",
]);

/**
 * Returning `undefined` from a mutator leaves the record unchanged.
 * The mutator must be synchronous: it runs inside a row lock.
 */
export type Mutator<T> = (current: T) => T | undefined;

export interface RateHit {
  count: number;
  resetAt: number;
}

interface DocumentStore {
  get<T>(collection: Collection, id: string): Promise<T | null>;
  put<T>(collection: Collection, id: string, value: T, expiresAt?: Date | null): Promise<void>;
  /** Inserts only when no live record exists. Returns false if one already did. */
  insertIfAbsent<T>(collection: Collection, id: string, value: T, expiresAt?: Date | null): Promise<boolean>;
  update<T>(collection: Collection, id: string, mutate: Mutator<T>): Promise<T | null>;
  findWhere<T>(collection: Collection, match: Record<string, string>): Promise<T[]>;
  hit(key: string, windowMs: number): Promise<RateHit>;
}

function decode<T>(data: unknown): T {
  return (typeof data === "string" ? JSON.parse(data) : data) as T;
}

function assertCollection(collection: Collection): Collection {
  if (!COLLECTIONS.has(collection)) throw new Error(`Unknown collection: ${collection}`);
  return collection;
}

class MemoryStore implements DocumentStore {
  private tables = new Map<Collection, Map<string, { value: unknown; expiresAt: number | null }>>();
  private counters = new Map<string, RateHit>();

  private table(collection: Collection) {
    let table = this.tables.get(collection);
    if (!table) {
      table = new Map();
      this.tables.set(collection, table);
    }
    return table;
  }

  private live(collection: Collection, id: string) {
    const row = this.table(collection).get(id);
    if (!row) return null;
    if (row.expiresAt !== null && row.expiresAt <= Date.now()) {
      this.table(collection).delete(id);
      return null;
    }
    return row;
  }

  async get<T>(collection: Collection, id: string): Promise<T | null> {
    const row = this.live(collection, id);
    return row ? structuredClone(row.value as T) : null;
  }

  async put<T>(collection: Collection, id: string, value: T, expiresAt?: Date | null): Promise<void> {
    this.table(collection).set(id, {
      value: structuredClone(value),
      expiresAt: expiresAt ? expiresAt.getTime() : null,
    });
  }

  async insertIfAbsent<T>(collection: Collection, id: string, value: T, expiresAt?: Date | null): Promise<boolean> {
    if (this.live(collection, id)) return false;
    await this.put(collection, id, value, expiresAt);
    return true;
  }

  async update<T>(collection: Collection, id: string, mutate: Mutator<T>): Promise<T | null> {
    const row = this.live(collection, id);
    if (!row) return null;
    const next = mutate(structuredClone(row.value as T));
    if (next === undefined) return structuredClone(row.value as T);
    row.value = structuredClone(next);
    return structuredClone(next);
  }

  async findWhere<T>(collection: Collection, match: Record<string, string>): Promise<T[]> {
    const results: T[] = [];
    for (const id of [...this.table(collection).keys()]) {
      const row = this.live(collection, id);
      if (!row) continue;
      const value = row.value as Record<string, unknown>;
      if (Object.entries(match).every(([key, expected]) => value[key] === expected)) {
        results.push(structuredClone(row.value as T));
      }
    }
    return results;
  }

  async hit(key: string, windowMs: number): Promise<RateHit> {
    const now = Date.now();
    const current = this.counters.get(key);
    if (!current || current.resetAt <= now) {
      const fresh = { count: 1, resetAt: now + windowMs };
      this.counters.set(key, fresh);
      return { ...fresh };
    }
    current.count += 1;
    return { ...current };
  }
}

class PostgresStore implements DocumentStore {
  private sql: postgres.Sql;
  private ready: Promise<void> | null = null;

  constructor(url: string) {
    this.sql = postgres(url, { max: 5, idle_timeout: 20, prepare: false, onnotice: () => {} });
  }

  private ensureSchema(): Promise<void> {
    if (!this.ready) {
      const schema = readFileSync(path.join(process.cwd(), "src/lib/db/schema.sql"), "utf8");
      this.ready = this.sql.unsafe(schema).then(() => undefined);
      this.ready.catch(() => {
        this.ready = null;
      });
    }
    return this.ready;
  }

  async get<T>(collection: Collection, id: string): Promise<T | null> {
    await this.ensureSchema();
    const table = assertCollection(collection);
    const rows = await this.sql.unsafe(
      `select data from ${table} where id = $1 and (expires_at is null or expires_at > now())`,
      [id]
    );
    return rows.length ? decode<T>(rows[0].data) : null;
  }

  async put<T>(collection: Collection, id: string, value: T, expiresAt?: Date | null): Promise<void> {
    await this.ensureSchema();
    const table = assertCollection(collection);
    await this.sql.unsafe(
      `insert into ${table} (id, data, expires_at, updated_at) values ($1, $2::text::jsonb, $3, now())
       on conflict (id) do update set data = excluded.data, expires_at = excluded.expires_at, updated_at = now()`,
      [id, JSON.stringify(value), expiresAt ? expiresAt.toISOString() : null]
    );
  }

  async insertIfAbsent<T>(collection: Collection, id: string, value: T, expiresAt?: Date | null): Promise<boolean> {
    await this.ensureSchema();
    const table = assertCollection(collection);
    const rows = await this.sql.unsafe(
      `insert into ${table} (id, data, expires_at) values ($1, $2::text::jsonb, $3)
       on conflict (id) do update set data = excluded.data, expires_at = excluded.expires_at, updated_at = now()
         where ${table}.expires_at is not null and ${table}.expires_at <= now()
       returning id`,
      [id, JSON.stringify(value), expiresAt ? expiresAt.toISOString() : null]
    );
    return rows.length > 0;
  }

  async update<T>(collection: Collection, id: string, mutate: Mutator<T>): Promise<T | null> {
    await this.ensureSchema();
    const table = assertCollection(collection);
    const result = await this.sql.begin(async (tx) => {
      const rows = await tx.unsafe(
        `select data from ${table} where id = $1 and (expires_at is null or expires_at > now()) for update`,
        [id]
      );
      if (!rows.length) return null;
      const current = decode<T>(rows[0].data);
      const next = mutate(current);
      if (next === undefined) return current;
      await tx.unsafe(`update ${table} set data = $2::text::jsonb, updated_at = now() where id = $1`, [
        id,
        JSON.stringify(next),
      ]);
      return next;
    });
    return result as T | null;
  }

  async findWhere<T>(collection: Collection, match: Record<string, string>): Promise<T[]> {
    await this.ensureSchema();
    const table = assertCollection(collection);
    const keys = Object.keys(match);
    if (keys.some((key) => !/^[A-Za-z0-9_]+$/.test(key))) throw new Error("Invalid match key");
    const clauses = keys.map((key, index) => `data->>'${key}' = $${index + 1}`);
    const rows = await this.sql.unsafe(
      `select data from ${table}
       where ${clauses.length ? clauses.join(" and ") : "true"}
         and (expires_at is null or expires_at > now())`,
      keys.map((key) => match[key])
    );
    return rows.map((row) => decode<T>(row.data));
  }

  async hit(key: string, windowMs: number): Promise<RateHit> {
    await this.ensureSchema();
    const rows = await this.sql.unsafe(
      `insert into rate_limits (key, count, window_start) values ($1, 1, now())
       on conflict (key) do update set
         count = case when rate_limits.window_start + ($2 * interval '1 millisecond') <= now()
                      then 1 else rate_limits.count + 1 end,
         window_start = case when rate_limits.window_start + ($2 * interval '1 millisecond') <= now()
                             then now() else rate_limits.window_start end
       returning count, extract(epoch from window_start) * 1000 as started`,
      [key, windowMs]
    );
    return { count: Number(rows[0].count), resetAt: Number(rows[0].started) + windowMs };
  }
}

const globalForStore = globalThis as unknown as { ragnarokStore?: DocumentStore };

export function getStore(): DocumentStore {
  if (!globalForStore.ragnarokStore) {
    const url = process.env.DATABASE_URL;
    if (url) {
      globalForStore.ragnarokStore = new PostgresStore(url);
    } else {
      if (process.env.NODE_ENV === "production") {
        console.warn("[ragnarok] DATABASE_URL is not set; scans and subscriptions are kept in memory only.");
      }
      globalForStore.ragnarokStore = new MemoryStore();
    }
  }
  return globalForStore.ragnarokStore;
}
