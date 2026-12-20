import { spawn } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const specs = fileURLToPath(new URL('../specs/', import.meta.url));
const replay = {
  connection: '../crates/arkham-proxy/src/e2e/model.rs',
  session: '../crates/arkham-proxy/src/e2e/session_model.rs',
  files: '../crates/arkham-session/src/files_model.rs',
};
const models = Object.keys(replay);
const seed = '0x61726b68';
const quint = process.platform === 'win32'
  ? ['pwsh.exe', '-NoProfile', '-File', fileURLToPath(new URL('./tasks/quint.ps1', import.meta.url))]
  : ['quint'];

// Requirements concerning one message, stream, codec, handshake or derived
// configuration rather than a state machine, and the tests that own them.
const tested = new Map();
for (const [ids, owner] of [
  ['INV-4 CONN-1 CONN-4 CONN-5 CONN-6 CONN-7 CONN-8 SEC-10 SEC-11 SEC-13 SEC-14 CONN-3 BOX-8', 'unit tests'],
  ['INV-2 INV-3 GRANT-3 GRANT-7 SEC-16 WIRE-2 WIRE-3 WIRE-5 WIRE-14 AUTH-1 AUTH-2 AUTH-3 AUTH-4 STAGE-2', 'property tests of the wire machines'],
  ['WIRE-6 WIRE-7 WIRE-9', 'property tests of the streaming matcher'],
  ['SEC-6', 'property tests of decoy generation'],
  ['REP-1 REP-3 REP-4 REP-5 REP-6 WIRE-8 WIRE-15 CODEC-1 CODEC-2 CODEC-3 CODEC-4 CODEC-5 CODEC-8 SEC-5 FS-8', 'the codec acceptance suite'],
  ['WIRE-10 WIRE-11 WIRE-12 GRANT-4 GRANT-5 CONN-2', 'acceptance tests'],
]) {
  for (const id of ids.split(' ')) tested.set(id, owner);
}
// A promise to the operator, a delivery plan, and a coverage goal.
const uncheckable = new Set(['BOX-7', 'STAGE-1', 'REP-2']);
// Witnesses reached only through actions the replay cannot drive. The replay
// header explains those actions under "Divergences the replay cannot drive".
const undrivable = new Set(['session_mbt.insideNotIntercepted', 'session_mbt.quicIntercepted']);

function fail(message, output) {
  if (output) console.log(output.trimEnd());
  throw new Error(message);
}

function runQuint(args, capture = true) {
  return new Promise((resolve, reject) => {
    const [command, ...prefix] = quint;
    const child = spawn(command, [...prefix, ...args], {
      cwd: specs,
      stdio: ['inherit', capture ? 'pipe' : 'inherit', 'inherit'],
    });
    let output = '';
    if (capture) {
      child.stdout.setEncoding('utf8');
      child.stdout.on('data', chunk => { output += chunk; });
    }
    child.once('error', reject);
    child.once('close', (status, signal) => resolve({ status: status ?? signal, output }));
  });
}

function* witnesses(output) {
  for (const [, name, count] of output.matchAll(/([A-Za-z0-9_]+) was observed in ([0-9]+) trace/g)) {
    yield [name, Number(count)];
  }
}

function* requirementIds(text) {
  for (const [id] of text.matchAll(/[A-Z]+-[0-9]+/g)) yield id;
}

function read(path) {
  return readFileSync(new URL(`../specs/${path}`, import.meta.url), 'utf8');
}

function record(owners, id, owner) {
  if (!owners.has(id)) owners.set(id, []);
  owners.get(id).push(owner);
}

function accountForRequirements() {
  const checked = new Map();
  const built = new Map();
  for (const model of models) {
    let section;
    let claimed = '';
    let docs = '';
    const named = new Set();
    for (const line of read(`${model}.qnt`).split(/\r?\n/)) {
      if (line.startsWith('// Checks:')) section = 'checks';
      else if (line.startsWith('// Holds by construction:')) section = 'built';
      else if (line === '//' || line.startsWith('module ')) section = undefined;

      if (section === 'checks') claimed += ` ${line.replace(/^\/\//, '')}`;
      if (section === 'built') {
        const entry = /^\/\/ - ([^:]+):/.exec(line);
        if (entry) {
          for (const id of requirementIds(entry[1])) record(built, id, model);
        }
      }
      const doc = /^ *\/\/\/ (.*)/.exec(line);
      if (doc) {
        docs += ` ${doc[1]}`;
        continue;
      }
      const invariant = /^ *invariant ([A-Za-z0-9_]+)/.exec(line);
      if (invariant) {
        const [, name] = invariant;
        for (const id of requirementIds(docs)) {
          if (!new RegExp(`(^|[^A-Z0-9-])${id}([^0-9]|$)`).test(claimed)) {
            fail(`${model}: invariant ${name} names ${id}, which the header does not list under Checks`);
          }
          named.add(id);
          record(checked, id, `${model}.${name}`);
        }
      }
      docs = '';
    }
    for (const id of requirementIds(claimed)) {
      if (!named.has(id)) fail(`${model}: the header lists ${id} under Checks, but no invariant names it`);
    }
  }

  const missing = [];
  console.log('Requirement accounting:');
  for (const line of read('../docs/engineering/requirements.md').split(/\r?\n/)) {
    const match = /^- \*\*([A-Z]+-[0-9]+)/.exec(line);
    if (!match) continue;
    const [, id] = match;
    let evidence;
    if (checked.has(id)) evidence = checked.get(id).join(' ');
    else if (built.has(id)) evidence = `holds by construction in ${built.get(id).join(' ')}`;
    else if (tested.has(id)) evidence = tested.get(id);
    else if (uncheckable.has(id)) evidence = 'FINDING, no test can check it';
    else {
      evidence = 'NOT ACCOUNTED FOR';
      missing.push(id);
    }
    console.log(`  ${id}: ${evidence}`);
  }
  if (missing.length) fail(`no model checks ${missing.join(' ')}`);
}

async function main() {
  for (const model of models) {
    for (const module of [model, `${model}_mbt`]) {
      const { status } = await runQuint(['typecheck', `${module}.qnt`], false);
      if (status !== 0) fail(`${module}: typecheck failed (exit status ${status})`);
    }
  }

  for (const model of models) {
    const { status, output } = await runQuint(['verify', '--backend', 'tlc', '--main', model, `${model}.qnt`]);
    if (status !== 0 || !output.includes('Model checking completed. No error has been found.')) {
      fail(`${model}: TLC did not pass cleanly (exit status ${status})`, output);
    }
    const stats = /([0-9,]+) states generated, ([0-9,]+) distinct states found/.exec(output);
    if (!stats) fail(`${model}: TLC did not report exploration counts`, output);
    const [, generated, distinct] = stats;
    console.log(`${model}: TLC explored ${distinct} distinct states (${generated} generated), every invariant holds`);
  }

  await Promise.all(models.map(async model => {
    console.log(`${model}: simulating 100000 traces, 40 steps each`);
    const { status, output } = await runQuint([
      'run', '--main', model, '--max-samples', '100000', '--max-steps', '40', '--seed', seed,
      '--verbosity', '2', `${model}.qnt`,
    ]);
    if (status !== 0 || !output.includes('[ok] No violation found')) {
      fail(`${model}: simulation did not pass cleanly (exit status ${status})`, output);
    }
    let seen = false;
    for (const [name, count] of witnesses(output)) {
      if (count === 0) fail(`${model}: witness ${name} was reached in no trace`);
      console.log(`${model}: witness ${name} reached in ${count} traces`);
      seen = true;
    }
    if (!seen) fail(`${model}: declares no witness`);
  }));

  const unreached = [];
  for (const model of models) {
    // Generate the same traces as the model-based replay: its implemented step,
    // seed and quint_run bounds. Quint defaults to 20 steps.
    const attribute = read(replay[model]);
    const samples = /max_samples = ([0-9]+)/.exec(attribute)?.[1];
    if (!samples) fail(`${model}: ${replay[model]} states no max_samples`);
    const steps = /max_steps = ([0-9]+)/.exec(attribute)?.[1] ?? '20';
    const module = `${model}_mbt`;
    const { status, output } = await runQuint([
      'run', '--main', module, '--step', 'implemented', '--seed', seed, '--max-samples', samples,
      '--max-steps', steps, '--mbt', '--verbosity', '2', `${module}.qnt`,
    ]);
    if (status !== 0) fail(`${module}: the replay's traces could not be generated (exit status ${status})`, output);
    let seen = false;
    for (const [name, count] of witnesses(output)) {
      console.log(`${module} (${samples} traces, ${steps} steps): witness ${name} reached in ${count} traces`);
      const witness = `${module}.${name}`;
      if (count === 0 && !undrivable.has(witness)) unreached.push(witness);
      seen = true;
    }
    if (!seen) fail(`${module}: quint reported no witness for the replay's traces`);
  }

  accountForRequirements();
  if (unreached.length) fail(`no replay trace reaches ${unreached.join(' ')}`);
}

main().catch(error => {
  console.error(`test:specs: ${error.message}`);
  process.exitCode = 1;
});
