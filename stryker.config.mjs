/** @type {import('@stryker-mutator/api/core').PartialStrykerOptions} */
export default {
  testRunner: 'vitest',
  // Core modules only: all of src/ (7381 mutants) was estimated at 1.5-2 h locally, past the 45-minute budget.
  // Config parsing, the HTTP layer, bearer auth, the write guard, posture and firewall logic.
  // Tool wiring, API wrappers, zod schemas and the server/transport glue are left out.
  mutate: [
    'src/config.ts',
    'src/http/**/*.ts',
    'src/mcp/auth.ts',
    'src/unifi/guard.ts',
    'src/unifi/endpoint-guard.ts',
    'src/unifi/policy-scope.ts',
    'src/unifi/posture.ts',
    'src/unifi/firewall-view.ts',
    'src/unifi/write-tools/common.ts',
    'src/unifi/write-tools/firewall-common.ts',
    '!**/*.test.ts',
    '!**/*.spec.ts',
    '!**/__tests__/**',
  ],
  reporters: ['clear-text', 'progress', 'html', 'json'],
  htmlReporter: { fileName: 'reports/mutation/index.html' },
  jsonReporter: { fileName: 'reports/mutation/mutation.json' },
  incremental: true,
  incrementalFile: 'reports/mutation/stryker-incremental.json',
  concurrency: 2,
  timeoutMS: 10000,
  timeoutFactor: 2,
  thresholds: { high: 80, low: 60, break: 71 }, // floor(baseline 76.3) - 5
};
