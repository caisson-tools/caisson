import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    environment: 'node',
    include: ['tests/**/*.test.ts'],
    testTimeout: 30000,
    poolOptions: {
      forks: { maxForks: 4 },
      threads: { maxThreads: 4 },
    },
  },
});
