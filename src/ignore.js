const HARD_IGNORED = new Set([
  '.git', 'node_modules', 'bower_components', '.hg', '.svn', 'dist', 'build', 'out',
  'coverage', '.next', '.nuxt', '.svelte-kit', '.turbo', '.cache', '.parcel-cache',
  'target', '__pycache__', '.pytest_cache', '.mypy_cache', '.venv', 'venv',
])

export const isHardIgnoredDir = (name) => HARD_IGNORED.has(name)

const escapeChar = (char) => (/[.+^${}()|[\]\\]/.test(char) ? `\\${char}` : char)

export function globToRegExp(pattern, negated = false) {
  let source = pattern
  let dirOnly = false
  let anchored = false

  if (source.endsWith('/')) {
    dirOnly = true
    source = source.replace(/\/+$/, '')
  }
  if (source.startsWith('/')) {
    anchored = true
    source = source.slice(1)
  }

  let body = ''
  for (let index = 0; index < source.length; index += 1) {
    const char = source[index]
    if (char === '*') {
      if (source[index + 1] === '*') {
        index += 1
        if (source[index + 1] === '/') {
          index += 1
          body += '(?:.*/)?'
        } else {
          body += '.*'
        }
      } else {
        body += '[^/]*'
      }
    } else if (char === '?') {
      body += '[^/]'
    } else if (char === '[') {
      const end = source.indexOf(']', index + 1)
      if (end === -1) {
        body += '\\['
      } else {
        body += source.slice(index, end + 1)
        index = end
      }
    } else {
      body += escapeChar(char)
    }
  }

  const hasSlash = source.includes('/')
  const prefix = anchored || hasSlash ? '^' : '(?:^|/)'
  const suffix = dirOnly ? '(?:/.*)?$' : '(?:$|/.*$)'
  const regex = new RegExp(`${prefix}${body}${suffix}`)
  return { negated, dirOnly, regex, source: pattern }
}

export function parseIgnore(content) {
  const rules = []
  for (const rawLine of String(content || '').split(/\r?\n/)) {
    let line = rawLine.trim()
    if (!line || line.startsWith('#')) continue
    let negated = false
    if (line.startsWith('!')) {
      negated = true
      line = line.slice(1).trim()
      if (!line) continue
    }
    rules.push(globToRegExp(line, negated))
  }
  return rules
}

export function createMatcher(ruleSets = []) {
  const rules = ruleSets.flat()
  return {
    rules,
    hasNegations: rules.some((rule) => rule.negated),
    isIgnored(relativePath) {
      let ignored = false
      for (const rule of rules) {
        if (rule.regex.test(relativePath)) ignored = !rule.negated
      }
      return ignored
    },
  }
}

const GENERATED_ASSET_DIRS = [
  /^android\/app\/src\/main\/assets\/public(?:\/|$)/,
  /^ios\/App\/App\/public(?:\/|$)/,
]

export const isGeneratedAssetDir = (relativePath) => GENERATED_ASSET_DIRS.some((pattern) => pattern.test(relativePath))

export const looksMinified = (content) => {
  if (content.length < 20000) return false
  const lines = content.split(/\r?\n/)
  return content.length / Math.max(lines.length, 1) > 250
}

export const isSkippedFile = (relativePath) => {
  const name = relativePath.split('/').pop()
  if (/^(?:package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb?|composer\.lock|Cargo\.lock|poetry\.lock|Pipfile\.lock|Gemfile\.lock)$/.test(name)) return true
  if (/\.min\.(?:js|css)$/i.test(name)) return true
  if (/\.map$/i.test(name)) return true
  return false
}
