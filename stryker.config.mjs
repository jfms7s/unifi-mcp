/** @type {import('@stryker-mutator/api/core').PartialStrykerOptions} */
export default {
  testRunner: 'vitest',
  // Core modules only: all of src/ ran past the 45-minute local budget, even with ignoreStatic.
  // Config parsing, the HTTP layer, bearer auth, the write guard, posture and firewall logic.
  // Tool wiring, API wrappers, zod schemas and the server/transport glue are left out.
  // Keep in sync with the paths: filter and the diff step in .github/workflows/mutation.yml.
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
  // Static mutants (module-level values such as the zod schemas) rerun the whole suite each.
  ignoreStatic: true,
  reporters: ['clear-text', 'progress', 'html', 'json'],
  htmlReporter: { fileName: 'reports/mutation/index.html' },
  jsonReporter: { fileName: 'reports/mutation/mutation.json' },
  incremental: true,
  incrementalFile: 'reports/mutation/stryker-incremental.json',
  concurrency: 2,
  timeoutMS: 10000,
  timeoutFactor: 2,
  thresholds: { high: 80, low: 60, break: 70 }, // floor(baseline 75.5) - 5
};
