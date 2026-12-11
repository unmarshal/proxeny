// Separate processes isolate artifact caches and module mocks from real-proof tests.
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const suites = ['wire', 'replay', 'sync', 'client', 'prover', 'signals', 'config', 'sw', 'pwa_session', 'onboarding', 'board', 'polls', 'messages', 'intro', 'reports', 'admin', 'guide_and_unread', 'settings_and_jobs', 'mutation_gate'];
const files = suites.map(name => fileURLToPath(new URL('./v2/' + name + '.mjs', import.meta.url)));
const result = spawnSync(
  process.execPath,
  ['--experimental-test-module-mocks', '--test', '--test-timeout=120000', ...files],
  { stdio: 'inherit' },
);
if (result.error) throw result.error;
process.exitCode = result.status ?? 1;
