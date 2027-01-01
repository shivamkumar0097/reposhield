export const DEFAULTS = {
  exclude: [],
  ignoreRules: [],
  categories: ['secret', 'code', 'file'],
  severity: 'low',
  failOn: 'high',
  maxFileSize: 1024 * 1024,
  color: true,
}

const VALID_CATEGORIES = new Set(DEFAULTS.categories)

export function normalizeConfig(raw = {}, source = 'config') {
  const config = { ...DEFAULTS }
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error(`${source} must be a JSON object`)
  }
  if (Array.isArray(raw.exclude)) config.exclude = raw.exclude.filter((item) => typeof item === 'string')
  if (Array.isArray(raw.ignoreRules)) config.ignoreRules = raw.ignoreRules.filter((item) => typeof item === 'string')
  if (Array.isArray(raw.categories)) {
    const categories = raw.categories.filter((item) => VALID_CATEGORIES.has(item))
    if (!categories.length) throw new Error(`${source}: categories must include secret, code or file`)
    config.categories = categories
  }
  for (const key of ['severity', 'failOn']) {
    if (raw[key] !== undefined) {
      if (!['low', 'medium', 'high', 'critical', 'never'].includes(raw[key]) || (key === 'severity' && raw[key] === 'never')) {
        throw new Error(`${source}: invalid ${key} "${raw[key]}"`)
      }
      config[key] = raw[key]
    }
  }
  if (raw.maxFileSize !== undefined) {
    if (!Number.isFinite(raw.maxFileSize) || raw.maxFileSize < 1) throw new Error(`${source}: maxFileSize must be a positive number`)
    config.maxFileSize = Math.floor(raw.maxFileSize)
  }
  if (typeof raw.color === 'boolean') config.color = raw.color
  return config
}
