import { createRequire } from 'node:module'

const require = createRequire(import.meta.url)
const PACKAGE = require('../../package.json')

export function renderJson(report) {
  return JSON.stringify({
    tool: 'reposhield',
    version: PACKAGE.version,
    scannedAt: new Date().toISOString(),
    directory: '.',
    filesScanned: report.filesScanned,
    filesSkipped: report.filesSkipped,
    durationMs: report.durationMs,
    summary: report.summary,
    gate: report.gate,
    findings: report.findings,
  }, null, 2)
}
