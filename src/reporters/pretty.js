import { createRequire } from 'node:module'

const require = createRequire(import.meta.url)
const PACKAGE = require('../../package.json')

export const COLORS = {
  reset: '\x1b[0m',
  bold: '\x1b[1m',
  dim: '\x1b[2m',
  red: '\x1b[31m',
  green: '\x1b[32m',
  yellow: '\x1b[33m',
  cyan: '\x1b[36m',
  magenta: '\x1b[35m',
  brightRed: '\x1b[91m',
}

const SEVERITY_STYLE = {
  critical: { label: 'CRITICAL', color: 'brightRed' },
  high: { label: 'HIGH    ', color: 'red' },
  medium: { label: 'MEDIUM  ', color: 'yellow' },
  low: { label: 'LOW     ', color: 'cyan' },
}

const paint = (text, style, color) => (color ? `${COLORS[style]}${text}${COLORS.reset}` : text)

export function renderPretty(report, options = {}) {
  const color = Boolean(options.color)
  const lines = []
  const header = `RepoShield v${PACKAGE.version}`
  lines.push(paint(`${header} — scanned ${report.filesScanned} files in ${report.durationMs}ms`, 'bold', color))
  if (report.filesSkipped) {
    lines.push(paint(`${report.filesSkipped} files skipped (binary, empty or over size limit)`, 'dim', color))
  }
  lines.push('')

  if (!report.findings.length) {
    lines.push(paint('✓ No issues found', 'green', color))
    if (report.filesMatched !== undefined) {
      lines.push(paint(`${report.filesMatched} files matched for scanning, ${report.filesScanned} readable text files checked.`, 'dim', color))
    }
    return lines.join('\n')
  }

  let currentFile = null
  for (const finding of report.findings) {
    if (finding.file !== currentFile) {
      currentFile = finding.file
      lines.push(paint(finding.file, 'bold', color))
    }
    const style = SEVERITY_STYLE[finding.severity] || SEVERITY_STYLE.low
    const badge = paint(style.label, `bold;${style.color === 'brightRed' ? 'brightRed' : style.color}`, color)
    const location = `${finding.line}:${finding.column}`
    lines.push(`  ${badge} ${paint(location.padEnd(8), 'dim', color)} ${finding.title} ${paint(`(${finding.ruleId})`, 'dim', color)}`)
    if (finding.evidence) {
      lines.push(`           ${paint(`› ${finding.evidence}`, 'dim', color)}`)
    }
  }

  lines.push('')
  const { bySeverity } = report.summary
  const parts = ['critical', 'high', 'medium', 'low']
    .filter((level) => bySeverity[level] > 0)
    .map((level) => `${bySeverity[level]} ${level}`)
  const total = report.summary.total
  lines.push(paint(`Found ${total} issue${total === 1 ? '' : 's'}: ${parts.join(', ')}`, 'bold', color))
  if (report.gate) {
    const { failOn, failed } = report.gate
    if (failOn === 'never') {
      lines.push(paint('Fail threshold: never (advisory run)', 'dim', color))
    } else if (failed) {
      lines.push(paint(`Fail threshold: ${failOn} — failing this run`, 'red', color))
    } else {
      lines.push(paint(`Fail threshold: ${failOn} — passing (findings below threshold)`, 'green', color))
    }
  }
  return lines.join('\n')
}
