import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import { join, resolve } from 'node:path';
import test from 'node:test';
import { pathToFileURL } from 'node:url';
import { classifyMutantRun, parseMutationReport } from '../../scripts/mutation-check.mjs';

const ROOT = resolve(new URL('../..', import.meta.url).pathname);
const REPORTER_URL = pathToFileURL(resolve(ROOT, 'scripts/mutation-reporter.mjs')).href;

function runSyntheticSuite(source) {
  const dir = mkdtempSync(join(os.tmpdir(), 'proxeny-mut-gate-test-'));
  try {
    const file = join(dir, 'synthetic.mjs');
    writeFileSync(file, source);
    const childEnv = { ...process.env };
    delete childEnv.NODE_TEST_CONTEXT;
    const res = spawnSync(
      process.execPath,
      ['--experimental-test-module-mocks', '--test', `--test-reporter=${REPORTER_URL}`, file],
      { cwd: ROOT, encoding: 'utf8', env: childEnv },
    );
    return {
      code: res.status ?? 1,
      output: `${res.stdout ?? ''}\n${res.stderr ?? ''}`,
    };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test('mutation gate classifies module load crashes and ReferenceErrors as ERROR, only real assertion failures as KILLED', () => {
  const cases = [
    {
      name: 'top-level throw Error (module load crash)',
      source: `throw new Error('module load boom');\n`,
      expected: 'ERROR',
    },
    {
      name: 'top-level ReferenceError',
      source: `missingGlobalIdentifier();\n`,
      expected: 'ERROR',
    },
    {
      name: 'missing ESM import',
      source: `import './definitely-nonexistent-module-xyz.mjs';\n`,
      expected: 'ERROR',
    },
    {
      name: 'runtime ReferenceError inside test body',
      source: `
        import test from 'node:test';
        import assert from 'node:assert/strict';
        test('passes', () => assert.equal(1, 1));
        test('crashes', () => { nonexistentFn(); });
      `,
      expected: 'ERROR',
    },
    {
      name: 'real assertion failure inside test body',
      source: `
        import test from 'node:test';
        import assert from 'node:assert/strict';
        test('passes', () => assert.equal(1, 1));
        test('fails assertion', () => assert.equal(1, 2));
      `,
      expected: 'KILLED',
    },
    {
      name: 'all tests pass',
      source: `
        import test from 'node:test';
        import assert from 'node:assert/strict';
        test('passes', () => assert.equal(1, 1));
      `,
      expected: 'SURVIVED',
    },
  ];

  for (const c of cases) {
    const { code, output } = runSyntheticSuite(c.source);
    const report = parseMutationReport(output);
    assert.ok(report, `${c.name}: expected PROXENY_MUTATION_REPORT in output`);
    assert.equal(classifyMutantRun({ code, output, baselineTests: 2 }), c.expected, c.name);
  }
});
