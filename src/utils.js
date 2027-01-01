export const SEVERITIES = ['low', 'medium', 'high', 'critical']

export const severityRank = (level) => SEVERITIES.indexOf(level)

export const atOrAbove = (level, threshold) => severityRank(level) >= severityRank(threshold)

const PLACEHOLDER = /(your[_ -]?|example|sample|placeholder|changeme|change[_ -]?me|replace[_ -]?me|dummy|fake|mock|test|todo|xxxx|\*{3,}|<[^>]+>|\.\.\.|process\.env|import\.meta\.env)/i

export const looksLikePlaceholder = (value) => {
  if (!value) return true
  const cleaned = value.trim()
  if (cleaned.length < 8) return true
  if (PLACEHOLDER.test(cleaned)) return true
  if (/^(.)\1+$/.test(cleaned)) return true
  if (/^(0123|1234|abcd|qwerty|password|letmein|admin)/i.test(cleaned)) return true
  return false
}

export function maskSecret(value) {
  const raw = String(value ?? '')
  if (/-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(raw)) return '-----BEGIN ... PRIVATE KEY-----'
  if (raw.length <= 8) return '•'.repeat(raw.length)
  return `${raw.slice(0, 4)}…${raw.slice(-4)} (${raw.length} chars)`
}

export const maskLine = (line, raw, masked) => {
  const trimmed = line.trim()
  if (!raw || !trimmed) return trimmed.slice(0, 160)
  const replaced = trimmed.split(raw).join(masked)
  return replaced.length > 160 ? `${replaced.slice(0, 157)}...` : replaced
}
