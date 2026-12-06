import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    include: ['tests/install/**/*.test.ts'],
    testTimeout: 300_000,
    hookTimeout: 600_000,
    pool: 'forks',
    fileParallelism: false,
  },
});
