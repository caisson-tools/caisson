import path from 'node:path';

export interface SwarmConfig {
  port: number;
  dbPath: string;
  gitRoot: string;
  blobRoot: string;
  envCacheRoot: string;
  migrationsDir: string;
  publicBaseUrl: string;
  ociRuntime?: string;
  allowInsecureWebhooks: boolean;
}

export function loadConfig(): SwarmConfig {
  const dataDir = process.env.DATA_DIR ?? './data';
  return {
    port: Number(process.env.PORT ?? 8787),
    dbPath: path.resolve(process.env.DB_PATH ?? path.join(dataDir, 'caisson.db')),
    gitRoot: path.resolve(process.env.GIT_ROOT ?? path.join(dataDir, 'repos')),
    blobRoot: path.resolve(process.env.BLOB_ROOT ?? path.join(dataDir, 'blobs')),
    envCacheRoot: path.resolve(process.env.ENV_CACHE_ROOT ?? path.join(dataDir, 'env_cache')),
    migrationsDir: path.resolve(process.env.MIGRATIONS_DIR ?? './migrations'),
    publicBaseUrl: (process.env.PUBLIC_BASE_URL ?? 'http://localhost:8787').replace(/\/+$/, ''),
    ociRuntime: process.env.OCI_RUNTIME?.trim() || undefined,
    allowInsecureWebhooks: process.env.ALLOW_INSECURE_WEBHOOKS === '1',
  };
}
