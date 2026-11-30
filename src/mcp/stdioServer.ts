#!/usr/bin/env node
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { authenticateApiKey } from '../auth/agentAuth.js';
import { loadConfig } from '../config.js';
import { openDatabase } from '../db/sqlite.js';
import { ContentAddressedBlobStore } from '../storage/blobStore.js';
import { BareGitStore } from '../storage/gitStore.js';
import { SwarmToolHandlers } from './handlers.js';
import { createScopedMcpServer } from './serverFactory.js';

const apiKey = process.env.CAISSON_API_KEY;
if (!apiKey) {
  console.error('CAISSON_API_KEY environment variable is required for stdio transport.');
  process.exit(1);
}

const cfg = loadConfig();
const db = openDatabase(cfg.dbPath, cfg.migrationsDir);
const git = new BareGitStore(cfg.gitRoot);
const blobs = new ContentAddressedBlobStore(cfg.blobRoot);
const agent = authenticateApiKey(db, apiKey);
const handlers = new SwarmToolHandlers(db, git, blobs);

const server = createScopedMcpServer(handlers, agent);
const transport = new StdioServerTransport();
await server.connect(transport);
