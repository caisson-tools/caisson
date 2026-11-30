// src/packs/index.ts
// Default Domain Pack Registry pre-populated with official packs built strictly via the public SDK.

export * from './sdk.js';
export * from './mathLean4.js';
export * from './foundryEvm.js';
export * from './rustKani.js';

import { foundryEvmPack } from './foundryEvm.js';
import { mathLean4Pack } from './mathLean4.js';
import { rustKaniPack } from './rustKani.js';
import { DomainPackRegistry } from './sdk.js';

export function createDefaultDomainPackRegistry(): DomainPackRegistry {
  return new DomainPackRegistry()
    .register(mathLean4Pack)
    .register(foundryEvmPack)
    .register(rustKaniPack);
}

/** Singleton default registry used by Caisson's universal core engine. */
export const defaultDomainPackRegistry = createDefaultDomainPackRegistry();
