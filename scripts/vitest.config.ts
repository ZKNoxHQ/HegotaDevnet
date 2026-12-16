import { defineConfig } from 'vitest/config';

// tests of the bench logic (scripts/lib/bench.ts) : npm run test:bench
export default defineConfig({ test: { root: import.meta.dirname, include: ['test/**/*.test.ts'] } });
