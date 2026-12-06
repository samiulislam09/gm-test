import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    include: ['tests/**/*.test.ts', 'src/**/*.test.ts'],
    exclude: ['tests/install/**', 'node_modules/**'],
    testTimeout: 30_000,
    pool: 'forks',
  },
});
