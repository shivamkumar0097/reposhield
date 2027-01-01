import { test } from 'node:test'
import assert from 'node:assert/strict'
import { renderPretty } from '../src/reporters/pretty.js'
import { renderJson } from '../src/reporters/json.js'
import { renderSarif } from '../src/reporters/sarif.js'

const RAW_SECRET = 'AKIAZ7Q2LMNOPQRSTUVW'

const report = {
  filesScanned: 12,
  filesSkipped: 2,
  filesMatched: 14,
  durationMs: 18,
  findings: [
    {
      ruleId: 'aws-access-key-id',
      title: 'AWS access key ID',
      severity: 'critical',
      category: 'secret',
      message: 'AWS access key IDs can identify your account.',
      file: 'src/config.js',
      line: 3,
      column: 15,
      evidence: 'const key = "AKIA…UVWX (20 chars)"',
    },
    {
      ruleId: 'eval-call',
      title: 'Dynamic code evaluation with eval()',
      severity: 'medium',
      category: 'code',
      message: 'eval() executes arbitrary strings.',
      file: 'src/run.js',
      line: 7,
      column: 10,
      evidence: 'eval(code)',
    },
  ],
  summary: { total: 2, bySeverity: { critical: 1, high: 0, medium: 1, low: 0 }, byCategory: { secret: 1, code: 1, file: 0 } },
  gate: { failOn: 'high', failed: true },
}

test('pretty reporter renders grouped findings, summary and gate state', () => {
  const text = renderPretty(report, { color: false })
  assert.match(text, /RepoShield v1\.0\.0/)
  assert.match(text, /src\/config\.js/)
  assert.match(text, /CRITICAL\s+3:15/)
  assert.match(text, /aws-access-key-id/)
  assert.match(text, /Found 2 issues: 1 critical, 1 medium/)
  assert.match(text, /Fail threshold: high — failing this run/)
  assert.ok(!text.includes('\x1b['))
  assert.ok(!text.includes(RAW_SECRET))
})

test('pretty reporter handles clean runs and color output', () => {
  const clean = { ...report, findings: [], summary: { total: 0, bySeverity: { critical: 0, high: 0, medium: 0, low: 0 }, byCategory: { secret: 0, code: 0, file: 0 } }, gate: { failOn: 'high', failed: false } }
  const text = renderPretty(clean, { color: true })
  assert.match(text, /No issues found/)
  assert.match(text, /\x1b\[/)
})

test('json reporter emits machine-readable summary and findings', () => {
  const parsed = JSON.parse(renderJson(report))
  assert.equal(parsed.tool, 'reposhield')
  assert.equal(parsed.version, '1.0.0')
  assert.equal(parsed.directory, '.')
  assert.equal(parsed.summary.total, 2)
  assert.equal(parsed.gate.failed, true)
  assert.equal(parsed.findings.length, 2)
  assert.ok(Date.parse(parsed.scannedAt) > 0)
})

test('sarif reporter produces SARIF 2.1.0 with valid rule indexes and levels', () => {
  const sarif = JSON.parse(renderSarif(report))
  assert.equal(sarif.version, '2.1.0')
  assert.equal(sarif.runs.length, 1)
  const { tool, results } = sarif.runs[0]
  assert.equal(tool.driver.name, 'RepoShield')
  assert.equal(tool.driver.rules.length, 2)
  assert.equal(results.length, 2)
  for (const result of results) {
    assert.ok(tool.driver.rules[result.ruleIndex].id === result.ruleId)
    assert.ok(result.locations[0].physicalLocation.artifactLocation.uri)
    assert.ok(result.locations[0].physicalLocation.region.startLine >= 1)
  }
  assert.equal(results[0].level, 'error')
  assert.equal(results[1].level, 'warning')
  assert.equal(tool.driver.rules[0].properties['security-severity'], '9.5')
  assert.ok(!JSON.stringify(sarif).includes(RAW_SECRET))
})
