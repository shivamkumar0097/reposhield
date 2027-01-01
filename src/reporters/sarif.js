import { createRequire } from 'node:module'
import { allRules } from '../scanner.js'
import { HOMEPAGE } from '../version.js'

const require = createRequire(import.meta.url)
const PACKAGE = require('../../package.json')

const LEVEL = { critical: 'error', high: 'error', medium: 'warning', low: 'note' }
const SECURITY_SCORE = { critical: 9.5, high: 8.0, medium: 5.5, low: 3.0 }

export function renderSarif(report) {
  const usedRules = [...new Set(report.findings.map((finding) => finding.ruleId))]
  const ruleIndex = new Map(usedRules.map((ruleId, index) => [ruleId, index]))
  const rules = usedRules.map((ruleId) => {
    const rule = allRules.find((item) => item.id === ruleId)
    return {
      id: rule.id,
      name: rule.title.replace(/[^A-Za-z0-9]+/g, ''),
      shortDescription: { text: rule.title },
      fullDescription: { text: rule.description },
      helpUri: HOMEPAGE,
      defaultConfiguration: { level: LEVEL[rule.severity] },
      properties: {
        category: rule.category,
        severity: rule.severity,
        'security-severity': String(SECURITY_SCORE[rule.severity]),
        tags: ['security', rule.category],
      },
    }
  })

  const results = report.findings.map((finding) => ({
    ruleId: finding.ruleId,
    ruleIndex: ruleIndex.get(finding.ruleId) ?? 0,
    level: LEVEL[finding.severity],
    message: { text: finding.evidence ? `${finding.message} (evidence: ${finding.evidence})` : finding.message },
    locations: [{
      physicalLocation: {
        artifactLocation: { uri: finding.file },
        region: {
          startLine: Math.max(1, finding.line),
          startColumn: Math.max(1, finding.column),
        },
      },
    }],
    properties: {
      severity: finding.severity,
      category: finding.category,
    },
  }))

  const sarif = {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{
      tool: {
        driver: {
          name: 'RepoShield',
          semanticVersion: PACKAGE.version,
          informationUri: HOMEPAGE,
          rules,
        },
      },
      results,
      properties: {
        filesScanned: report.filesScanned,
        filesSkipped: report.filesSkipped,
        summary: report.summary,
      },
    }],
  }
  return JSON.stringify(sarif, null, 2)
}
