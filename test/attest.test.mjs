import assert from 'node:assert/strict';
import {execFile} from 'node:child_process';
import {mkdtemp, readFile, rm} from 'node:fs/promises';
import {createRequire} from 'node:module';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {test} from 'node:test';
import {promisify} from 'node:util';

// Run the actual github-script body with the same inputs as the Actions runner.
const workflows = await Promise.all(['build', 'bake'].map(async name => {
  const yaml = await readFile(new URL(`../.github/workflows/${name}.yml`, import.meta.url), 'utf8');
  return yaml.replaceAll('\r\n', '\n').split('        id: prepare-attest\n')[1];
}));
test('Build and Bake use the same attestation steps', () => {
  assert.equal(workflows[0], workflows[1]);
});
const script = workflows[0].split('          script: |\n')[1].split('\n      -\n')[0];
const AsyncFunction = (async () => {}).constructor;
const prepare = new AsyncFunction('require', 'core', 'exec', script);
const first = {imageName: 'ghcr.io/example/a', imageDigest: `sha256:${'1'.repeat(64)}`};
const second = {imageName: 'ghcr.io/example/b', imageDigest: `sha256:${'2'.repeat(64)}`};
const amd = {platform: {os: 'linux', architecture: 'amd64'}, digest: 'amd'};
const arm = {platform: {os: 'linux', architecture: 'arm64', variant: 'v8'}, digest: 'arm'};
const attestation = {platform: {os: 'unknown', architecture: 'unknown'}};
const spdx = name => ({SPDX: {name, spdxVersion: 'SPDX-2.3', SPDXID: 'SPDXRef-DOCUMENT'}});

async function run(t, images, inspect) {
  const dir = await mkdtemp(join(tmpdir(), 'attest-'));
  t.after(() => rm(dir, {recursive: true, force: true}));
  const outputs = {};
  const core = {
    getInput: key => ({images: JSON.stringify(images), 'sbom-dir': dir})[key],
    getBooleanInput: key => key === 'sbom' && !!inspect,
    setOutput: (key, value) => { outputs[key] = value; }
  };
  await prepare(createRequire(import.meta.url), core, {
    async getExecOutput(cmd, args, options) {
      assert.equal(cmd, 'docker');
      assert.equal(options.silent, true);
      assert.deepEqual(args.slice(0, 3), ['buildx', 'imagetools', 'inspect']);
      return {stdout: JSON.stringify(await inspect(args.at(-1), args[3], args))};
    }
  });
  const {include} = JSON.parse(outputs.matrix);
  for (const entry of include) {
    if (entry.sbomPath) entry.document = JSON.parse(await readFile(join(dir, entry.sbomPath), 'utf8'));
  }
  return {include, artifact: outputs['artifact-name']};
}

test('provenance only preserves each digest and skips Docker and artifact upload', async t => {
  const {include, artifact} = await run(t, [first, second]);
  assert.deepEqual(include, [first, second].map(image => ({...image, primary: true})));
  assert.equal(artifact, undefined);
});

test('single-platform indexes keep separate documents and unique artifact names', async t => {
  const inspect = (ref, flag) => flag === '--raw' ? {manifests: [amd, attestation]} : spdx(ref);
  const {include, artifact} = await run(t, [first, second], inspect);
  assert.ok(artifact);
  assert.notEqual(artifact, (await run(t, [first], inspect)).artifact);
  assert.deepEqual(include.map(e => e.document.name), [first, second].map(e => `${e.imageName}@${e.imageDigest}`));
});

test('shared index uses one inspection pair and one provenance per image', async t => {
  let calls = 0;
  const {include} = await run(t, [first, {...second, imageDigest: first.imageDigest}], (ref, flag) => {
    calls++;
    assert.equal(ref, `${first.imageName}@${first.imageDigest}`);
    return flag === '--raw' ? {manifests: [amd, attestation, arm, attestation]}
      : {'linux/amd64': spdx('amd'), 'linux/arm64': spdx('arm')};
  });
  assert.equal(calls, 2);
  assert.deepEqual(include.map(e => e.primary), [true, false, true, false]);
  for (const entry of include) assert.equal(entry.platformDigest, entry.document.name);
});

test('missing platform SBOM fails before signing', async t => {
  await assert.rejects(run(t, [first], (_, flag) => flag === '--raw'
    ? {manifests: [amd, arm]} : {'linux/amd64': spdx('amd')}), /linux\/arm64\/v8/);
});

test('public Buildx OCI index', {skip: !process.env.TEST_BUILDX_INDEX}, async t => {
  const [imageName, imageDigest] = process.env.TEST_BUILDX_INDEX.split('@');
  const {include} = await run(t, [{imageName, imageDigest}], async (_, __, args) => {
    const {stdout} = await promisify(execFile)('docker', args, {maxBuffer: 128 * 1024 * 1024});
    return JSON.parse(stdout);
  });
  assert.ok(include.length > 1);
  assert.equal(include.filter(e => e.primary).length, 1);
  t.diagnostic(`${include.length} SPDX documents`);
});
