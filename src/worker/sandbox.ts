// Re-exports unified Docker+gVisor / Modal Starter execution adapter (Workstream E1)
export { executeVerifierContainer as runOciVerifier, executeVerifierContainer } from './executionAdapter.js';
export type { VerifierExecParams, VerifierResult } from './executionAdapter.js';
