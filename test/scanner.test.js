import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, mkdir, writeFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { scanDirectory, allRules } from '../src/scanner.js'

const AWS_KEY = ['AKIA', 'Z7Q2LMNOPQRSTUVW'].join('')
const GITHUB_TOKEN = ['ghp_', 'a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8'].join('')
const HIGH_ENTROPY = 'Zx9Qw7Lm3Pv8Rt2Kb6Nc4Yh1'
const GENERIC_PASSWORD = 'Q7m2Xp9Lr4Tz8Vw3Kb6N'

async function makeFixture() {
  const root = await mkdtemp(join(tmpdir(), 'reposhield-'))
  await mkdir(join(root, 'src'), { recursive: true })
  await mkdir(join(root, 'node_modules', 'pkg'), { recursive: true })
  await mkdir(join(root, 'dist'), { recursive: true })
  await mkdir(join(root, 'ignored'), { recursive: true })

  await writeFile(join(root, 'src', 'config.js'), [
    `export const key = "${AWS_KEY}"`,
    `export const db = "postgresql://admin:${HIGH_ENTROPY}@db.example.com/app"`,
    'export const safe = 42',
    '',
  ].join('\n'))
  await writeFile(join(root, 'src', 'unsafe.js'), 'export const run = (code) => eval(code)\nexport const agent = { rejectUnauthorized: false }\n')
  await writeFile(join(root, 'src', 'token.js'), `const headers = { Authorization: "Bearer ${GENERIC_PASSWORD}" }\n`)
  await writeFile(join(root, '.env'), `API_KEY=${HIGH_ENTROPY}\nDEBUG=true\n`)
  await writeFile(join(root, '.env.example'), 'API_KEY=your_api_key_here\n')
  await writeFile(join(root, 'src', 'placeholder.js'), `const config = { apiKey: 'your_api_key_here' }\n`)
  await writeFile(join(root, 'node_modules', 'pkg', 'index.js'), `const t = "${GITHUB_TOKEN}"\n`)
  await writeFile(join(root, 'dist', 'bundle.js'), `const t = "${GITHUB_TOKEN}"\n`)
  await writeFile(join(root, 'ignored', 'secret.js'), `const t = "${GITHUB_TOKEN}"\n`)
  await writeFile(join(root, 'binary.dat'), Buffer.concat([Buffer.from([0, 1, 2, 3]), Buffer.from(`token=${GITHUB_TOKEN}`)]))
  await writeFile(join(root, 'package-lock.json'), `{"token": "${GITHUB_TOKEN}"}`)
  await writeFile(join(root, '.gitignore'), 'ignored/\n')
  return root
}

test('scanner finds secrets, risky code and sensitive files while skipping ignored content', async () => {
  const root = await makeFixture()
  try {
    const report = await scanDirectory(root)
    const ids = (file) => report.findings.filter((finding) => finding.file === file).map((finding) => finding.ruleId)

    assert.ok(ids('src/config.js').includes('aws-access-key-id'))
    assert.ok(ids('src/config.js').includes('database-uri-credentials'))
    assert.ok(ids('src/unsafe.js').includes('eval-call'))
    assert.ok(ids('src/token.js').includes('bearer-token'))
    assert.ok(ids('.env').includes('sensitive-env-file'))
    assert.ok(ids('.env').includes('env-secret-assignment'))
    assert.equal(ids('.env.example').length, 0)
    assert.equal(ids('src/placeholder.js').length, 0)

    const files = new Set(report.findings.map((finding) => finding.file))
    assert.equal(files.has('node_modules/pkg/index.js'), false)
    assert.equal(files.has('dist/bundle.js'), false)
    assert.equal(files.has('ignored/secret.js'), false)
    assert.equal(files.has('binary.dat'), false)
    assert.equal(files.has('package-lock.json'), false)

    for (const finding of report.findings) {
      assert.ok(finding.file && finding.line >= 1 && finding.column >= 1)
      for (const forbidden of [AWS_KEY, GITHUB_TOKEN, HIGH_ENTROPY, GENERIC_PASSWORD]) {
        assert.ok(!JSON.stringify(finding).includes(forbidden), `finding leaked raw secret: ${finding.ruleId}`)
      }
    }

    assert.equal(report.summary.total, report.findings.length)
    assert.equal(report.summary.byCategory.file >= 1, true)
    assert.equal(report.summary.byCategory.secret >= 3, true)
    assert.equal(report.summary.byCategory.code >= 2, true)
    assert.ok(report.filesScanned > 0)
  } finally {
    await rm(root, { recursive: true, force: true })
  }
})

test('scanner respects categories, ignored rules and severity filters', async () => {
  const root = await makeFixture()
  try {
    const secretsOnly = await scanDirectory(root, { categories: ['secret'] })
    assert.equal(secretsOnly.findings.every((finding) => finding.category === 'secret'), true)

    const ignored = await scanDirectory(root, { ignoreRules: ['aws-access-key-id', 'eval-call'] })
    assert.equal(ignored.findings.some((finding) => finding.ruleId === 'aws-access-key-id'), false)
    assert.equal(ignored.findings.some((finding) => finding.ruleId === 'eval-call'), false)

    const criticalOnly = await scanDirectory(root, { severity: 'critical' })
    assert.equal(criticalOnly.findings.every((finding) => ['critical', 'high'].includes(finding.severity)), true)
    assert.ok(criticalOnly.findings.length > 0)
  } finally {
    await rm(root, { recursive: true, force: true })
  }
})

test('scanner honours maxFileSize and onlyFiles', async () => {
  const root = await makeFixture()
  try {
    const only = await scanDirectory(root, { onlyFiles: ['src/unsafe.js'] })
    assert.deepEqual([...new Set(only.findings.map((finding) => finding.file))], ['src/unsafe.js'])

    const tiny = await scanDirectory(root, { maxFileSize: 5 })
    assert.equal(tiny.findings.length, 0)
    assert.ok(tiny.filesSkipped > 0)
  } finally {
    await rm(root, { recursive: true, force: true })
  }
})

test('every rule has valid metadata and unique ids', () => {
  const ids = new Set()
  for (const rule of allRules) {
    assert.ok(rule.id && !ids.has(rule.id), `duplicate or missing id: ${rule.id}`)
    ids.add(rule.id)
    assert.ok(['secret', 'code', 'file'].includes(rule.category))
    assert.ok(['low', 'medium', 'high', 'critical'].includes(rule.severity))
    assert.ok(rule.title && rule.description)
    if (rule.category === 'file') assert.equal(typeof rule.test, 'function')
    else assert.ok(rule.pattern instanceof RegExp)
  }
})

test('scanner skips Capacitor generated assets and minified bundles', async () => {
  const root = await makeFixture()
  try {
    await mkdir(join(root, 'android', 'app', 'src', 'main', 'assets', 'public', 'assets'), { recursive: true })
    await writeFile(join(root, 'android', 'app', 'src', 'main', 'assets', 'public', 'assets', 'vendor.js'), `const t = "${GITHUB_TOKEN}"\n`)
    await writeFile(join(root, 'src', 'bundle.js'), `${'x'.repeat(21000)}\nconst t = "${GITHUB_TOKEN}"\n`)
    const report = await scanDirectory(root)
    const files = new Set(report.findings.map((finding) => finding.file))
    assert.equal(files.has('android/app/src/main/assets/public/assets/vendor.js'), false)
    assert.equal(files.has('src/bundle.js'), false)
    assert.ok(!files.has('src/bundle.js'))
    assert.ok(report.filesSkipped >= 2)
  } finally {
    await rm(root, { recursive: true, force: true })
  }
})
