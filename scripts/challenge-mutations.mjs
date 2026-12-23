// Tier A mutation gate for the Attribute Gate Challenge. Run only from a
// committed baseline. Every source mutation must build, move the complete
// production artifact hash, fail its named assertion, restore byte-for-byte,
// return to the original hash, and pass the owner again.
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { readFileSync, readdirSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const sourceFile = 'src/attribute-challenge.ts';
const cases = [
  {
    name: 'Doctor-only holder is issued Cardiology too',
    before: "const bobLabels = options.coherentHolder === 'bob' ? [DOCTOR_LABEL, CARDIOLOGY_LABEL] : [DOCTOR_LABEL];",
    after: "const bobLabels = options.coherentHolder === 'bob' ? [DOCTOR_LABEL, CARDIOLOGY_LABEL] : [DOCTOR_LABEL, CARDIOLOGY_LABEL];",
    owner: 'independently reproduces every selector fixture with real BLS12-381 FAME',
  },
  {
    name: 'Cardiology-only holder is issued Doctor too',
    before: "const eveLabels = options.coherentHolder === 'eve' ? [DOCTOR_LABEL, CARDIOLOGY_LABEL] : [CARDIOLOGY_LABEL];",
    after: "const eveLabels = options.coherentHolder === 'eve' ? [DOCTOR_LABEL, CARDIOLOGY_LABEL] : [DOCTOR_LABEL, CARDIOLOGY_LABEL];",
    owner: 'independently reproduces every selector fixture with real BLS12-381 FAME',
  },
  {
    name: 'target policy drops the Cardiology requirement',
    before: "const policy = and([attr('Doctor', 'challenge-doctor'), attr('Cardiology', 'challenge-cardiology')], 'challenge-and');",
    after: "const policy = and([attr('Doctor', 'challenge-doctor'), attr('Cardiology', 'challenge-cardiology')].slice(0, 1), 'challenge-and');",
    owner: 'runs both strongest splices through decryption and rejects their tags',
  },
  {
    name: 'Doctor selector is ignored',
    before: 'const doctorComponent = holders[doctorHolder]!.sk.get(DOCTOR_LABEL);',
    after: 'const doctorComponent = holders[doctorHolder * 0 + DOCTOR]!.sk.get(DOCTOR_LABEL);',
    owner: 'independently reproduces every selector fixture with real BLS12-381 FAME',
  },
  {
    name: 'Cardiology selector is ignored',
    before: 'const cardiologyComponent = holders[cardiologyHolder]!.sk.get(CARDIOLOGY_LABEL);',
    after: 'const cardiologyComponent = holders[cardiologyHolder * 0 + CARDIOLOGIST]!.sk.get(CARDIOLOGY_LABEL);',
    owner: 'independently reproduces every selector fixture with real BLS12-381 FAME',
  },
  {
    name: 'decryption result is ignored in favor of the true record key',
    before: 'const opened = await openRecord(result.recovered, sealed);',
    after: 'const opened = await openRecord(result.ok ? element : element, sealed);',
    owner: 'runs both strongest splices through decryption and rejects their tags',
  },
  {
    name: 'a rejected authenticated record is awarded a win',
    before: 'const won = opened.ok && opened.plaintext === targetRecord;',
    after: 'const won = !opened.ok;',
    owner: 'runs both strongest splices through decryption and rejects their tags',
  },
  {
    name: 'an opened record is compared with the wrong text, so no key ever wins',
    before: 'const won = opened.ok && opened.plaintext === targetRecord;',
    after: 'const won = opened.ok && opened.plaintext === targetRecord.toUpperCase();',
    owner: 'opens the record with a coherent key, and fails once one part comes from the other holder',
  },
  {
    name: 'global selector is ignored',
    before: 'const global = holders[globalHolder]!;',
    after: 'const global = holders[globalHolder * 0 + DOCTOR]!;',
    owner: 'opens the record with a coherent key, and fails once one part comes from the other holder',
  },
  {
    name: "sk' always comes from Bob",
    before: 'skPrime: global.skPrime,',
    after: 'skPrime: holders[DOCTOR]!.skPrime,',
    owner: 'opens the record with a coherent key, and fails once one part comes from the other holder',
  },
  {
    name: 'game scalars come from a fixed source',
    before: 'rng: RandomSource = secureRandom,',
    after: 'rng: RandomSource = { ...secureRandom, scalar: () => 7n, nonZeroScalar: () => 7n },',
    owner: 'draws every game secret from the crypto random source by default',
  },
  {
    name: 'plain arrays are accepted as Python bytes',
    before: 'if (!(raw instanceof Uint8Array)) {',
    after: 'if (!(raw instanceof Uint8Array) && !Array.isArray(raw)) {',
    owner: 'rejects wrong return types, lengths and selector values by actual cause',
  },
  {
    name: 'two-byte selector inputs are accepted',
    before: "const selectors = readBytes(raw, 'build_input()', { exact: SELECTOR_BYTES });",
    after: "const selectors = readBytes(raw, 'build_input()', { exact: SELECTOR_BYTES - 1 });",
    owner: 'rejects wrong return types, lengths and selector values by actual cause',
  },
  {
    name: 'selector value two is accepted',
    before: 'if (selector !== DOCTOR && selector !== CARDIOLOGIST) {',
    after: 'if (selector !== DOCTOR && selector !== CARDIOLOGIST && selector !== 2) {',
    owner: 'rejects wrong return types, lengths and selector values by actual cause',
  },
];

function run(command, args, timeout = 300_000) {
  return spawnSync(command, args, {
    encoding: 'utf8',
    env: { ...process.env, CI: '1', NO_COLOR: '1' },
    maxBuffer: 32 * 1024 * 1024,
    timeout,
  });
}

function output(result) {
  return `${result.stdout ?? ''}${result.stderr ?? ''}`;
}

function requirePass(result, label) {
  if (result.status !== 0 || result.error || result.signal) {
    throw new Error(`${label} failed (status ${result.status}, signal ${result.signal ?? 'none'}):\n${output(result).slice(-4000)}`);
  }
}

function build(label) {
  requirePass(run('npm', ['run', 'build']), label);
}

function artifactHash() {
  const hash = createHash('sha256');
  const walk = (directory) => {
    for (const entry of readdirSync(directory).sort()) {
      const path = join(directory, entry);
      if (statSync(path).isDirectory()) walk(path);
      else hash.update(path).update(readFileSync(path));
    }
  };
  walk('dist');
  return hash.digest('hex');
}

function owner(title) {
  return run('npx', ['vitest', 'run', 'src/attribute-challenge.test.ts', '-t', title]);
}

function requireOwnerGreen(result, testCase, label) {
  requirePass(result, label);
  const text = output(result);
  if (!/Tests\s+1 passed\b/.test(text) || /Tests\s+1 failed\b/.test(text)) {
    throw new Error(`${testCase.name}: ${label} did not run exactly one passing owner:\n${text.slice(-3000)}`);
  }
}

function requireOwnerRed(result, testCase) {
  const text = output(result);
  if (result.status === 0) throw new Error(`${testCase.name}: mutation survived its owner`);
  if (/No test files found|Cannot find module|Failed to load|error TS\d+|Test timed out|timeout of/.test(text)) {
    throw new Error(`${testCase.name}: infrastructure failure is not a mutation kill:\n${text.slice(-3000)}`);
  }
  if (!text.includes(testCase.owner) || !/Tests\s+1 failed\b/.test(text)) {
    throw new Error(`${testCase.name}: named owner did not fail exactly once:\n${text.slice(-3000)}`);
  }
  return text;
}

if (run('git', ['diff', '--quiet', 'HEAD', '--', sourceFile]).status !== 0) {
  throw new Error(`commit ${sourceFile} before running Challenge mutations`);
}

build('baseline build');
const baseline = artifactHash();
requirePass(run('npx', ['vitest', 'run']), 'whole unmutated unit suite');
const evidence = [];

for (const [index, testCase] of cases.entries()) {
  requireOwnerGreen(owner(testCase.owner), testCase, 'baseline owner');
  const original = readFileSync(sourceFile, 'utf8');
  if (original.split(testCase.before).length !== 2) {
    throw new Error(`${testCase.name}: source anchor must occur exactly once`);
  }
  let mutantHash;
  let failure;
  try {
    writeFileSync(sourceFile, original.replace(testCase.before, testCase.after));
    const diff = output(run('git', ['diff', '--no-ext-diff', '--', sourceFile], 60_000));
    if (!diff.trim()) throw new Error(`${testCase.name}: mutation produced no source diff`);
    build(`${testCase.name}: mutant build`);
    mutantHash = artifactHash();
    if (mutantHash === baseline) throw new Error(`${testCase.name}: production artifact hash did not move`);
    failure = requireOwnerRed(owner(testCase.owner), testCase);
    evidence.push({
      name: testCase.name,
      sourceFile,
      owningTest: testCase.owner,
      baselineHash: baseline,
      mutantHash,
      sourceDiffNonEmpty: true,
      artifactHashMoved: true,
      owningTestFailed: true,
      failureExcerpt: failure.split('\n').filter((line) => /AssertionError|expected|received|FAIL/.test(line)).slice(0, 8),
    });
  } finally {
    writeFileSync(sourceFile, original);
    if (readFileSync(sourceFile, 'utf8') !== original) throw new Error(`${testCase.name}: source did not restore byte-for-byte`);
    build(`${testCase.name}: restore build`);
    if (artifactHash() !== baseline) throw new Error(`${testCase.name}: restored production hash differs from baseline`);
  }
  requireOwnerGreen(owner(testCase.owner), testCase, 'restored owner');
  evidence.at(-1).restoredGreen = true;
  writeFileSync('challenge-mutation-evidence.json', `${JSON.stringify(evidence, null, 2)}\n`);
  console.log(`caught ${index + 1}/${cases.length}: ${testCase.name}`);
}

requirePass(run('npx', ['vitest', 'run']), 'whole restored unit suite');
console.log(`all ${evidence.length}/${cases.length} Challenge mutations caught; source and production artifact restored exactly`);
