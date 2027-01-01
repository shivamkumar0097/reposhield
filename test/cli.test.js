import { test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync, execFileSync } from 'node:child_process'
import { mkdtemp, mkdir, writeFile, readFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'

const BIN = resolve(import.meta.dirname, '..', 'bin', 'reposhield.js')
const ENV = { ...process.env, NO_COLOR: '1' }
const AWS_KEY = ['AKIA', 'Z7Q2LMNOPQRSTUVW'].join('')
const GITHUB_TOKEN = ['ghp_', 'a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8'].join('')
const BEARER_TOKEN = 'Q7m2Xp9Lr4Tz8Vw3Kb6N'

const cli = (args, cwd) => spawnSync(process.execPath, [BIN, ...args], { cwd, encoding: 'utf8', env: ENV })

async function withRepo(files, fn) {
  const root = await mkdtemp(join(tmpdir(), 'reposhield-cli-'))
  try {
    for (const [path, content] of Object.entries(files)) {
      await mkdir(join(root, path, '..'), { recursive: true })
      await writeFile(join(root, path), content)
    }
    await fn(root)
  } finally {
    await rm(root, { recursive: true, force: true })
  }
}

test('clean repository exits 0 with a clean report', async () => {
  await withRepo({ 'src/app.js': 'export const answer = 42\n' }, (root) => {
    const result = cli(['.', '--format', 'json'], root)
    assert.equal(result.status, 0)
    const parsed = JSON.parse(result.stdout)
    assert.equal(parsed.summary.total, 0)
    assert.equal(parsed.gate.failed, false)
  })
})

test('findings at or above fail-on exit 1 and below threshold exit 0', async () => {
  await withRepo({ 'src/headers.js': `export const headers = { Authorization: "Bearer ${BEARER_TOKEN}" }\n` }, async (root) => {
    const failing = cli(['.', '--format', 'json'], root)
    assert.equal(failing.status, 1)
    const parsed = JSON.parse(failing.stdout)
    assert.equal(parsed.gate.failed, true)
    assert.ok(parsed.findings.some((finding) => finding.ruleId === 'bearer-token'))
    assert.equal(parsed.findings.every((finding) => finding.severity === 'high'), true)
    assert.ok(!failing.stdout.includes(BEARER_TOKEN))

    const passing = cli(['.', '--format', 'json', '--fail-on', 'critical'], root)
    assert.equal(passing.status, 0)
    assert.equal(JSON.parse(passing.stdout).gate.failed, false)

    const advisory = cli(['.', '--format', 'json', '--fail-on', 'never'], root)
    assert.equal(advisory.status, 0)
  })
})

test('sarif output can be written to a file', async () => {
  await withRepo({ 'src/config.js': `export const key = "${AWS_KEY}"\n` }, async (root) => {
    const result = cli(['.', '--format', 'sarif', '--output', 'reports/out.sarif'], root)
    assert.equal(result.status, 1)
    assert.match(result.stdout, /Report written to reports\/out\.sarif/)
    const sarif = JSON.parse(await readFile(join(root, 'reports', 'out.sarif'), 'utf8'))
    assert.equal(sarif.version, '2.1.0')
    assert.equal(sarif.runs[0].results[0].ruleId, 'aws-access-key-id')
    assert.match(sarif.runs[0].results[0].message.text, /evidence/)
    assert.ok(!JSON.stringify(sarif).includes(AWS_KEY))
  })
})

test('config file and CLI flags filter rules', async () => {
  await withRepo({
    'src/config.js': `export const key = "${AWS_KEY}"\nexport const run = (code) => eval(code)\n`,
    '.reposhieldrc.json': JSON.stringify({ ignoreRules: ['aws-access-key-id'], failOn: 'medium', categories: ['code'] }),
  }, async (root) => {
    const result = cli(['.', '--format', 'json'], root)
    assert.equal(result.status, 1)
    const parsed = JSON.parse(result.stdout)
    assert.deepEqual([...new Set(parsed.findings.map((finding) => finding.ruleId))], ['eval-call'])
    assert.equal(parsed.gate.failOn, 'medium')

    const overridden = cli(['.', '--format', 'json', '--ignore-rule', 'eval-call'], root)
    assert.equal(overridden.status, 0)
    assert.equal(JSON.parse(overridden.stdout).summary.total, 0)

    const noConfig = cli(['.', '--format', 'json', '--no-config'], root)
    assert.equal(noConfig.status, 1)
    assert.ok(JSON.parse(noConfig.stdout).findings.some((finding) => finding.ruleId === 'aws-access-key-id'))
  })
})

test('--staged only scans staged files', async () => {
  await withRepo({
    'staged.js': `export const key = "${AWS_KEY}"\n`,
    'unstaged.js': `export const token = "${GITHUB_TOKEN}"\n`,
  }, async (root) => {
    execFileSync('git', ['init', '-q'], { cwd: root, stdio: 'ignore' })
    execFileSync('git', ['add', 'staged.js'], { cwd: root, stdio: 'ignore' })

    const result = cli(['.', '--staged', '--format', 'json'], root)
    assert.equal(result.status, 1)
    const parsed = JSON.parse(result.stdout)
    assert.ok(parsed.findings.length > 0)
    assert.deepEqual([...new Set(parsed.findings.map((finding) => finding.file))], ['staged.js'])
  })
})

test('invalid usage returns exit code 2 with a helpful message', async () => {
  const unknown = cli(['--bogus'], process.cwd())
  assert.equal(unknown.status, 2)
  assert.match(unknown.stderr, /unknown option: --bogus/)

  const badFormat = cli(['.', '--format', 'xml'], process.cwd())
  assert.equal(badFormat.status, 2)
  assert.match(badFormat.stderr, /invalid format/)

  const missingPath = cli(['./definitely-not-here'], process.cwd())
  assert.equal(missingPath.status, 2)
  assert.match(missingPath.stderr, /path not found/)

  const missingValue = cli(['.', '--format'], process.cwd())
  assert.equal(missingValue.status, 2)
  assert.match(missingValue.stderr, /requires a value/)
})

test('help, version and rule listing work', () => {
  const help = cli(['--help'], process.cwd())
  assert.equal(help.status, 0)
  assert.match(help.stdout, /Usage/)
  assert.match(help.stdout, /--fail-on/)

  const version = cli(['--version'], process.cwd())
  assert.equal(version.status, 0)
  assert.match(version.stdout.trim(), /^\d+\.\d+\.\d+$/)

  const rules = cli(['--list-rules'], process.cwd())
  assert.equal(rules.status, 0)
  assert.match(rules.stdout, /aws-access-key-id/)
  assert.match(rules.stdout, /sensitive-env-file/)
  assert.match(rules.stdout, /eval-call/)
})
