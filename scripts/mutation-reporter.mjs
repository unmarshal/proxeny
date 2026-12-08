const CRASH_ERROR_NAMES = new Set(['ReferenceError', 'SyntaxError']);
const CRASH_ERROR_CODES = new Set(['ERR_MODULE_NOT_FOUND', 'ERR_INVALID_MODULE_SPECIFIER']);

function unwrapErrorChain(err) {
  const chain = [];
  const seen = new Set();
  let cur = err;
  while (cur && typeof cur === 'object' && !seen.has(cur)) {
    seen.add(cur);
    chain.push(cur);
    cur = cur.cause;
  }
  return chain;
}

function isFileExitFailure(data, chain) {
  const root = chain[0];
  if (!root || chain.length !== 1) return false;
  if (root.code === 'ERR_TEST_FAILURE' && typeof root.exitCode === 'number') {
    return true;
  }
  return (
    root.code === 'ERR_TEST_FAILURE' &&
    root.error === 'test failed' &&
    typeof data?.name === 'string' &&
    data.name.endsWith('.mjs')
  );
}

function findCodeCrash(chain) {
  for (const item of chain) {
    if (CRASH_ERROR_NAMES.has(item.name)) {
      return item.name;
    }
    if (CRASH_ERROR_CODES.has(item.code)) {
      return item.code;
    }
  }
  return null;
}

export default async function* mutationReporter(source) {
  let passed = 0;
  let realTestFailures = 0;
  let fileCrash = false;
  let codeCrash = false;
  const crashes = [];

  for await (const event of source) {
    if (event.type === 'test:pass') {
      if (event.data?.details?.type !== 'suite') {
        passed += 1;
      }
      continue;
    }
    if (event.type === 'test:fail') {
      const chain = unwrapErrorChain(event.data?.details?.error);
      if (isFileExitFailure(event.data, chain)) {
        fileCrash = true;
        crashes.push({ name: event.data?.name ?? '<file>', reason: 'file-level process crash' });
        continue;
      }
      const crashReason = findCodeCrash(chain);
      if (crashReason) {
        codeCrash = true;
        crashes.push({ name: event.data?.name ?? '<test>', reason: crashReason });
        continue;
      }
      if (event.data?.details?.type !== 'suite') {
        realTestFailures += 1;
      }
    }
  }

  yield `PROXENY_MUTATION_REPORT:${JSON.stringify({
    passed,
    realTestFailures,
    fileCrash,
    codeCrash,
    crashes,
  })}\n`;
}
