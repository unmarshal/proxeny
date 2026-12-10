import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import { join, resolve } from 'node:path';
import test from 'node:test';
import { pathToFileURL } from 'node:url';
import { classifyMutantRun, parseMutationReport, runSuite } from '../../scripts/mutation-check.mjs';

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

function isProcessAlive(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    if (err && err.code === 'ESRCH') {
      return false;
    }
    throw err;
  }
}

async function waitForReap(pid, maxWaitMs = 1_500) {
  const deadline = Date.now() + maxWaitMs;
  while (Date.now() < deadline) {
    if (!isProcessAlive(pid)) {
      return true;
    }
    await new Promise(resolveWait => setTimeout(resolveWait, 25));
  }
  return !isProcessAlive(pid);
}

test('runSuite kills the entire process group (test worker and nested subprocess) on timeout', async () => {
  const dir = mkdtempSync(join(os.tmpdir(), 'proxeny-mut-timeout-test-'));
  const pidFile = join(dir, 'pids.json');
  const tmpPidFile = join(dir, 'pids.json.tmp');
  const hungPath = join(dir, 'hung.mjs');
  let recordedPids = null;
  let parentPid = null;

  writeFileSync(
    hungPath,
    `
      import { spawn } from 'node:child_process';
      import { renameSync, writeFileSync } from 'node:fs';
      import test from 'node:test';

      test('spins with a nested child process until killed', async () => {
        const nested = spawn(
          process.execPath,
          ['-e', "process.stdout.write('1'); setInterval(() => {}, 60_000);"],
          { stdio: ['ignore', 'pipe', 'ignore'] },
        );
        await new Promise((resolveReady, rejectReady) => {
          nested.stdout.once('data', () => {
            nested.stdout.destroy();
            resolveReady();
          });
          nested.once('error', rejectReady);
        });
        writeFileSync(
          ${JSON.stringify(tmpPidFile)},
          JSON.stringify({ workerPid: process.pid, nestedPid: nested.pid }),
        );
        renameSync(${JSON.stringify(tmpPidFile)}, ${JSON.stringify(pidFile)});
        // Spin synchronously so only SIGKILL to the process group can terminate the hung worker.
        for (;;) {}
      });
    `,
  );

  try {
    const res = await runSuite(dir, 'hung.mjs', {}, { timeoutMs: 6_000 });
    parentPid = res.pid;
    assert.equal(res.code, 124);
    assert.equal(res.timedOut, true);
    assert.equal(
      classifyMutantRun({ code: res.code, output: `${res.stdout}\n${res.stderr}`, baselineTests: 1 }),
      'ERROR',
    );
    assert.equal(existsSync(pidFile), true, 'expected hung test worker to record child PIDs');
    recordedPids = JSON.parse(readFileSync(pidFile, 'utf8'));
    assert.ok(Number.isInteger(recordedPids.workerPid) && recordedPids.workerPid > 0);
    assert.ok(Number.isInteger(recordedPids.nestedPid) && recordedPids.nestedPid > 0);
    assert.notEqual(recordedPids.workerPid, recordedPids.nestedPid);
    assert.notEqual(recordedPids.workerPid, parentPid);

    assert.equal(await waitForReap(recordedPids.workerPid), true, 'hung worker PID stayed alive after timeout');
    assert.equal(await waitForReap(recordedPids.nestedPid), true, 'nested child PID stayed alive after timeout');
  } finally {
    const cleanupPids = [];
    if (recordedPids) {
      cleanupPids.push(recordedPids.workerPid, recordedPids.nestedPid);
    } else if (existsSync(pidFile)) {
      try {
        const fallback = JSON.parse(readFileSync(pidFile, 'utf8'));
        cleanupPids.push(fallback.workerPid, fallback.nestedPid);
      } catch {
        // Ignore partial fixture writes.
      }
    }
    for (const pid of cleanupPids) {
      if (Number.isInteger(pid) && pid > 0) {
        try {
          process.kill(pid, 'SIGKILL');
        } catch {
          // Already terminated.
        }
      }
    }
    if (process.platform !== 'win32' && Number.isInteger(parentPid) && parentPid > 0 && parentPid !== process.pid) {
      try {
        process.kill(-parentPid, 'SIGKILL');
      } catch {
        // Already terminated.
      }
    }
    rmSync(dir, { recursive: true, force: true });
  }
});
