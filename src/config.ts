import path from 'node:path';

export type DbDriver = 'sqlite' | 'postgres';
export type SandboxBackend = 'docker' | 'modal' | 'firecracker';

export interface SwarmConfig {
  port: number;
  dbDriver: DbDriver;
  databaseUrl?: string;
  dbPath: string;
  gitRoot: string;
  blobRoot: string;
  envCacheRoot: string;
  migrationsDir: string;
  pgMigrationsDir: string;
  publicBaseUrl: string;
  ociRuntime?: string;
  sandboxBackend: SandboxBackend;
  workerConcurrency: number;
  allowInsecureWebhooks: boolean;
}

export function loadConfig(): SwarmConfig {
  const dataDir = process.env.DATA_DIR ?? './data';
  const databaseUrl = process.env.DATABASE_URL?.trim() || undefined;
  const rawDriver = (process.env.CAISSON_DB_DRIVER ?? (databaseUrl ? 'postgres' : 'sqlite')).toLowerCase();
  const dbDriver: DbDriver = rawDriver === 'postgres' || rawDriver === 'postgresql' ? 'postgres' : 'sqlite';

  const rawBackend = (process.env.CAISSON_SANDBOX_BACKEND ?? 'docker').toLowerCase();
  const sandboxBackend: SandboxBackend =
    rawBackend === 'modal' || rawBackend === 'firecracker' ? rawBackend : 'docker';

  const parsedConc = Number(process.env.CAISSON_WORKER_CONCURRENCY ?? 2);
  const workerConcurrency = Number.isFinite(parsedConc) && parsedConc >= 1 ? Math.floor(parsedConc) : 2;

  return {
    port: Number(process.env.PORT ?? 8787),
    dbDriver,
    databaseUrl,
    dbPath: path.resolve(process.env.DB_PATH ?? path.join(dataDir, 'caisson.db')),
    gitRoot: path.resolve(process.env.GIT_ROOT ?? path.join(dataDir, 'repos')),
    blobRoot: path.resolve(process.env.BLOB_ROOT ?? path.join(dataDir, 'blobs')),
    envCacheRoot: path.resolve(process.env.ENV_CACHE_ROOT ?? path.join(dataDir, 'env_cache')),
    migrationsDir: path.resolve(process.env.MIGRATIONS_DIR ?? './migrations'),
    pgMigrationsDir: path.resolve(process.env.PG_MIGRATIONS_DIR ?? './migrations_pg'),
    publicBaseUrl: (process.env.PUBLIC_BASE_URL ?? 'http://localhost:8787').replace(/\/+$/, ''),
    ociRuntime: process.env.OCI_RUNTIME?.trim() || undefined,
    sandboxBackend,
    workerConcurrency,
    allowInsecureWebhooks: process.env.ALLOW_INSECURE_WEBHOOKS === '1',
  };
}
